import SwiftUI
import Combine

/// App-wide state across one or more connected workspaces. skwod hosts nothing: each workspace is a
/// friend's self-hosted server, held as a fully isolated identity (own account/keys/cache). The user
/// can be in several at once and switch between them; the "active" workspace drives every chat view.
@MainActor
final class AppState: ObservableObject {
    /// All workspaces the user has joined (persisted, tokens in Keychain).
    @Published private(set) var workspaces: [Workspace] = []
    /// The workspace currently in view.
    @Published private(set) var current: Workspace? {
        // A call is carried by the skwod it was started in, and by no other (`VoiceCallState`).
        didSet { if call.inCall { perform(call.skwodChanged(to: current?.id, signedOut: current?.isSignedOut ?? true)) } }
    }
    @Published var deviceId: String?
    @Published var restoring = true
    /// A security event the user must see: a contact's safety number changed, this device moved to
    /// the Signal protocol, or the app/server need updating. Shown as an alert at the root.
    @Published var securityNotice: SecurityAlert? {
        didSet { if securityNotice == nil, oldValue != nil { showNextNotice() } }
    }
    /// Notices waiting behind the one on screen. EVERY notice is shown, in order; a second one is
    /// never dropped because a first is up.
    private var noticeQueue: [SecurityAlert] = []

    /// Show `alert` now, or queue it behind the notice already on screen.
    func enqueueNotice(_ alert: SecurityAlert) {
        if securityNotice == alert || noticeQueue.contains(alert) { return }
        if securityNotice == nil { securityNotice = alert } else { noticeQueue.append(alert) }
    }

    private func showNextNotice() {
        guard !noticeQueue.isEmpty else { return }
        // Give SwiftUI a beat to take the dismissed alert down before presenting the next.
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(400))
            guard let self, self.securityNotice == nil, !self.noticeQueue.isEmpty else { return }
            self.securityNotice = self.noticeQueue.removeFirst()
        }
    }

    /// The user chose the action a notice offers ("Open conversation", "Connect", a recovery key).
    func perform(_ action: SecurityAlert.Action) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            switch action {
            case .openConversation(let userId, let workspaceId):
                // The decision is made on the conversation's banner, which shows every held key
                // and binds Accept to that fingerprint (build 54 review, L2) — never here, from
                // a notice that names one device. In the skwod the notice was about.
                guard self.chatModel?.spacesWorkspaceId == workspaceId,
                      let dm = self.chatModel?.dms.first(where: { $0.peerUserId == userId }) else { return }
                await self.openFromNotification(workspaceId: workspaceId, tag: "", scope: "dm:\(dm.conversationId)")
            case .useFallback(let workspaceId):
                self.fallbackApproved.insert(workspaceId)
                if let w = self.workspaces.first(where: { $0.id == workspaceId }), self.current?.id == workspaceId {
                    await self.activate(w)
                }
            case .saveRecoveryKey(let reason):
                self.recoveryKeyPrompt = reason
            }
        }
    }

    /// p2p workspaces the user has agreed (this launch) to reach through their https address
    /// when the host cannot be reached by key. Switching transports is never automatic.
    private var fallbackApproved: Set<String> = []
    private var fallbackAsked: Set<String> = []
    /// This account already has a device, so this one must be linked from it (or the account
    /// restored / reset) before it can do anything encrypted. Drives `DeviceLinkSheet`.
    @Published var needsDeviceLink = false
    /// The skwod (workspace id) whose host is newer than this app: it refuses what this build
    /// sends (426 / an unbindable session). Drives `HostNewerBanner` — never a sign-out.
    @Published var hostNewerWorkspaceId: String?
    /// nil = not yet checked; true/false = may use the app. Always true unless the build opts into
    /// the paywall (`SKWOD_PAYWALL`, off by default — see docs/APPLE.md).
    @Published var entitled: Bool?
    /// The base URL to use for the active workspace RIGHT NOW: the https address of a classic
    /// server, or this launch's loopback proxy for a p2p host. Empty while a p2p host is
    /// unreachable. Never persisted, never shown, never logged.
    ///
    /// DERIVED, never stored on its own: the URL is kept together with the workspace it was
    /// resolved for (`LiveBase`), and reads as "" for any other workspace. `session` comes from
    /// `current`, so a request built from `session` + `serverURL` can never pair one skwod's
    /// token with another skwod's server — not even while a switch is still dialing.
    var liveBase: String {
        let url = LiveBase.url(liveBinding, for: current?.id)
        // Build 51: never a loopback URL whose session was closed (`isRetiredBase`): every raw
        // request reads this per request, so none goes to a port another process may now hold.
        // …nor one whose front is SUSPECT (back from the background, not yet proved ours).
        return url.isEmpty || RawSink.allows(url) ? url : ""
    }
    @Published private var liveBinding: LiveBase?
    /// An invite that arrived from outside (tapped `skwod://` link, scanned QR) and is waiting for
    /// the connect form. Already validated; the user still has to confirm by signing up / logging in.
    @Published var incomingInvite: String?
    /// Keeps trying to reach a p2p host that was unreachable when its workspace was activated.
    private var reconnectTask: Task<Void, Never>?
    private var p2pCancellable: AnyCancellable?
    private var networkObserver: NSObjectProtocol?
    /// The live E2EE client for the active workspace.
    var client: SkwodClient? { binding.bound?.client }
    /// `client` together with the workspace whose cache it has open. Anything that belongs to
    /// ONE workspace (the conversation stores) takes its client from here — never from
    /// `client` + `current`, which change at different moments while switching workspaces.
    var bound: BoundClient<SkwodClient>? { binding.bound }
    /// Where the client is put up (`bind`, by turn) and taken down (`dropClient`). `client` and
    /// `bound` are both read from it, so they cannot disagree.
    private let binding = ClientBinding<SkwodClient>()
    /// Build 51: the bind turn of the client that is up (nil: none), published — an open
    /// conversation is keyed on it, so it reloads from (and catches up through) every new client.
    @Published private(set) var clientTurn: Int?
    /// Build 51: become-active, wake, network back, connection re-established → one catch-up.
    var catchUpGate = CatchUpGate()
    /// When every joined channel was last swept, and whether the socket came up since.
    var lastChannelSweep: Date?
    var socketCameUpSinceSweep = true
    /// When the app may hold the encrypted cache; counts `activate` calls (one that suspended gives
    /// way to a later one, and to the background).
    let store = StoreLifecycle(lock: .shared, system: BackgroundTime.platform)
    /// The activation that is running, if it is the one that counts.
    private var activating: StoreLifecycle.Ticket?
    /// The bind turn of a client that was put up with no way to its host (`offlineBase`).
    private var offlineTurn: Int?
    /// A client is up and has been given a way to its host (which may still not answer).
    var clientIsOnline: Bool { bound != nil && offlineTurn != bound?.turn }
    /// The active skwod is being reached right now.
    var isConnecting: Bool { activating.map(store.holds) ?? false }
    /// No client — and any `bind` still in flight is over: it will assign nothing.
    private func dropClient() { binding.begin() }

    /// What is bound right now, to hold on to across a server call (`BindTicket`).
    func bindTicket() -> BindTicket? { BindTicket(workspaceId: bound?.workspaceId, turn: bound?.turn) }
    /// Is what `ticket` captured still bound? If not, what the call brought back is dropped.
    func holds(_ ticket: BindTicket) -> Bool { ticket.isCurrent(workspaceId: bound?.workspaceId, turn: bound?.turn) }
    /// An invite code carried over from sign-up: signing up only gates account creation, so the
    /// shell runs the actual server join (membership + key provisioning + channel discovery) with
    /// this code right after the first load.
    var pendingJoinCode: String?
    /// Background inbox sync for the active workspace: fulfills members' provision requests (host)
    /// and installs any relayed keys. Cancelled/restarted when the active workspace changes.
    var inboxTask: Task<Void, Never>?
    /// Live WebSocket relay for the active workspace: instant presence + message notifications.
    let realtime = Realtime()
    /// Who is typing in the open conversation (build 46).
    let typing = TypingCenter()
    /// Where each conversation was last read on this device (build 49: divider, bar, jump pill).
    let reads = ReadMarkerStore()
    /// E2EE avatars (profile pics, server icons, skwod icons) for the active workspace.
    let avatars = AvatarStore()
    /// Who is waiting to be let into each server of the active workspace (join requests + members
    /// the core is holding) — the "Waiting to join" list and its badge.
    let waiting = WaitingRoom()
    /// The local contact book of the active workspace: whose NAME this device stands behind,
    /// and how far (unverified / known / verified).
    let contacts = ContactBook()
    private var contactsCancellable: AnyCancellable?
    private var lockCancellable: AnyCancellable?
    // Live-sync bookkeeping (see LiveSync.swift).
    /// channel id → message ids announced by `message` events that still have to be fetched,
    /// decrypted and (if they turn out to be chat from someone else) notified about.
    var notifyQueue: [String: Set<String>] = [:]
    var notifyRunning: Set<String> = []
    /// Message ids already notified about, so a re-delivered event never notifies twice.
    var notified: Set<String> = []
    var mailboxBusy = false
    var mailboxAgain = false
    /// How many "link a device" requests arrived for this account while the app was running.
    @Published var linkRequests = 0
    /// The active ChatModel (set by ChatModel.bind) — lets the avatar store find my channels.
    weak var chatModel: ChatModel?
    /// Forwards nested store changes (avatars) up to `app.objectWillChange` so views observing only
    /// `@EnvironmentObject app` recompose when an avatar arrives/changes.
    private var nestedCancellable: AnyCancellable?
    private var waitingCancellable: AnyCancellable?
    private var openChatObserver: NSObjectProtocol?

    init() {
        reads.app = self
        binding.onChange = { [weak self] in
            guard let self else { return }
            let turn = self.binding.bound?.turn
            if self.clientTurn != turn { self.clientTurn = turn }
        }
        #if DEBUG
        E2E.atLaunch()
        E2E.startAccountDriver(self)
        #endif
        CallCoordinator.shared.app = self
        // While locked nothing of the app is mounted, and neither is a call (`VoiceCallState`).
        // A call answered while locked (the system call screen) connects once unlocked, as when
        // the call lived in its view.
        lockCancellable = AppLock.shared.$isLocked.removeDuplicates().sink { [weak self] locked in
            guard let self else { return }
            MainActor.assumeIsolated {
                if locked { self.perform(self.call.appLocked()) }
                else if let room = self.call.target, CallCoordinator.shared.session == nil {
                    CallCoordinator.shared.startCall(room)
                }
            }
        }
        #if os(macOS)
        // Every window closed (the app runs on in the menu bar): no call without a surface.
        VoiceWindowRule.install(self)
        #endif
        // Next version: the "new" indicators and the dock badge; on the Mac, what "in front" means
        // for notifications (`MacFocus`). A clicked notification is followed from here, not from a
        // view: on the Mac every window may be closed while the app runs in the menu bar.
        UnreadCenter.shared.bind(self)
        #if os(macOS)
        DispatchQueue.main.async { [weak self] in if let self { MacFocus.shared.bind(self) } }
        #endif
        openChatObserver = NotificationCenter.default.addObserver(forName: .skwodOpenChat, object: nil, queue: .main) { [weak self] note in
            let info = note.userInfo as? [String: String] ?? [:]
            MainActor.assumeIsolated {
                guard let self else { return }
                Task { await self.openFromNotification(workspaceId: info["workspace"] ?? "", tag: info["tag"] ?? "", scope: info["scope"] ?? "", token: info["token"] ?? "") }
            }
        }
        store.takeDown = { [weak self] in
            self?.reconnectTask?.cancel()
            self?.stopInboxSync()
            self?.dropClient()
        }
        #if os(iOS)
        store.suspectFronts = { [weak self] in P2PManager.shared.suspendAll(except: self?.callFrontExempt) }
        store.callIsLive = { [weak self] in
            CallManager.shared.isAnswered || (self?.activeCall != nil && CallCoordinator.shared.session?.phase != .failed)
        }
        // The app's own state, not the view's: a view is told of a change late, or — in a process
        // the system started in the background — not at all.
        let center = NotificationCenter.default
        sceneObservers = [
            center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: nil) { [weak self] _ in
                MainActor.assumeIsolated { self?.becameActive() }
            },
            center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: nil) { [weak self] _ in
                MainActor.assumeIsolated { self?.store.enteredBackground() }
            },
            // The phone was unlocked: a key that could not be read a moment ago can be now
            // (`ForegroundRecovery`: a client left up without its cache is put up again).
            center.addObserver(forName: UIApplication.protectedDataDidBecomeAvailableNotification, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.scheduleRecovery(fresh: false) }
            },
        ]
        // The app's phase as UIKit reports it, from launch on (the root and the privacy cover follow
        // it: `AppPhaseCenter`).
        _ = AppPhaseCenter.shared
        switch UIApplication.shared.applicationState {
        case .active: store.becameActive()
        // (Started by a push: not in use. `becameActive` says otherwise.)
        case .background: appActive = false; realtime.appActive = false; setInFront(false)
        default: break
        }
        #endif
        // Everything the live connection reports drives a refresh somewhere (LiveSync.swift).
        realtime.onEvent = { [weak self] topic, event, payload in self?.realtimeEvent(topic: topic, event: event, payload: payload) }
        realtime.onConnected = { [weak self] in self?.realtimeConnected() }
        typing.attach(self)
        nestedCancellable = avatars.objectWillChange
            .sink { [weak self] in self?.objectWillChange.send() }
        waiting.bind(self)
        contacts.bind(self)
        contactsCancellable = contacts.objectWillChange.sink { [weak self] in self?.objectWillChange.send() }
        waitingCancellable = waiting.objectWillChange
            .sink { [weak self] in self?.objectWillChange.send() }
        // The connection indicator reads P2PManager through `connection`.
        DirectRoutes.mayKeep = { [weak self] id in self?.workspaces.contains { $0.id == id && !$0.isSignedOut } == true }
        // Only a change of state (direct, relayed, reconnecting, …) redraws the app: the health
        // probe re-reads the latency every 5 s, and forwarding that redrew every view observing
        // the app — the open conversation's rows among them — mid-scroll. The pill shows the
        // latency itself (`ConnectionPill` observes P2PManager).
        p2pCancellable = P2PManager.shared.$quality
            .map { $0.mapValues(\.withoutLatency) }
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] _ in self?.objectWillChange.send() }
        networkObserver = NotificationCenter.default.addObserver(
            forName: .skwodNetworkChanged, object: nil, queue: .main
        ) { [weak self] _ in Task { @MainActor in await self?.connectionMayHaveChanged() } }
        // Build 51: a session's loopback proxy failed for good — replace it now.
        proxyClosedObserver = NotificationCenter.default.addObserver(
            forName: .skwodSessionProxyClosed, object: nil, queue: .main
        ) { [weak self] note in
            Task { @MainActor in
                guard let self, let key = note.object as? String, self.current?.id == key else { return }
                await self.checkConnection(urgent: true)
            }
        }
        #if os(macOS)
        // Back from sleep: the session (and the socket on it) may have died with the network.
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in Task { @MainActor in await self?.connectionMayHaveChanged(trigger: .wake) } }
        #endif
    }
    private var proxyClosedObserver: NSObjectProtocol?
    private var sceneObservers: [NSObjectProtocol] = []
    #if os(macOS)
    private var wakeObserver: NSObjectProtocol?
    #endif

    /// How the active workspace is reached right now (drives `ConnectionPill`).
    var connection: ConnectionQuality {
        guard let w = current else { return .offline }
        guard w.nodeId != nil else { return .server }
        // A p2p workspace currently served by its https fallback.
        if !liveBase.isEmpty, P2PManager.shared.liveBase(for: w.id) != liveBase { return .server }
        return P2PManager.shared.quality[w.id] ?? (liveBase.isEmpty ? .offline : .connecting)
    }

    /// Compatibility accessors so existing views keep working against the active workspace.
    var session: AuthSession? {
        // A workspace the server signed out has no session: the root shows the log-in screen.
        guard let w = current, !w.isSignedOut else { return nil }
        return AuthSession(userId: w.userId, token: wireToken(for: w), expiresAt: w.expiresAt)
    }

    /// Build 51: what the app's own requests present as the session. Through a p2p FRONT only
    /// the opaque credential `sign_in` handed out — the token itself never crosses loopback
    /// (nothing at all while there is none); to an https server, the token.
    func wireToken(for w: Workspace) -> String {
        let base = LiveBase.url(liveBinding, for: w.id)
        // Not bound right now: a p2p workspace presents nothing (its only target is a front).
        if base.isEmpty { return w.nodeId == nil ? w.token : "" }
        guard isFront(base) else { return w.token }
        guard let c = liveCredential, c.workspaceId == w.id else { return "" }
        return c.url
    }
    /// A front URL, or one shaped like it (suspect counts).
    private func isFront(_ base: String) -> Bool { isFrontBase(baseUrl: base) || isFrontSuspect(baseUrl: base) }

    /// The live record of `w` — only if it is still signed in with the same token.
    private func liveRecord(_ w: Workspace) -> Workspace? {
        let live = workspaces.first { $0.id == w.id }
        guard let live, LiveRecordRule.stillValid(liveId: live.id, liveSignedOut: live.isSignedOut, liveToken: live.token, startId: w.id, startToken: w.token) else { return nil }
        return live
    }

    /// The credential of the front the active workspace is bound through (`LiveBase` shape:
    /// workspace id + the credential).
    @Published private var liveCredential: LiveBase?
    /// The live base URL for REST/WebSocket calls against the active workspace ("" = unreachable).
    var serverURL: String { liveBase }

    /// A base URL that fails fast: lets the encrypted cache attach (history stays readable) while
    /// a p2p host is unreachable. Port 9 is "discard"; nothing listens there.
    private static let offlineBase = "http://127.0.0.1:9"

    /// Per-workspace cache file (isolated on disk by the workspace slug). On iOS it lives in the
    /// container shared with the notification extension when the build has one.
    private func cachePath(for w: Workspace) -> String {
        SharedContainer.cachePath(forWorkspace: w.id)
    }

    /// The call sheet: the server whose voice room is open (set by the Voice row, by answering a
    /// ring, or by a call answered on the system call screen). nil = no call.
    #if os(iOS)
    private var pushDebounce: Task<Void, Never>?

    /// The scene changed (or the screen locked): tell the server whether to push
    /// (`PushPresence` — at once when really away, after a grace when merely inactive, never
    /// during a call).
    func pushPhase(_ phase: PushPresence.Phase) {
        pushDebounce?.cancel(); pushDebounce = nil
        switch PushPresence.onPhase(phase, inCall: activeCall != nil) {
        case .active: realtime.sendPushState(active: true)
        case .background: realtime.sendPushState(active: false)
        case .backgroundAfter(let seconds):
            pushDebounce = Task { [weak self] in
                try? await Task.sleep(for: .seconds(seconds))
                guard !Task.isCancelled, let self, self.activeCall == nil else { return }
                self.realtime.sendPushState(active: false)
            }
        case .keep: break
        }
    }
    #endif

    /// A notification was opened (`Realtime` delegate): switch to its skwod if it is another
    /// one, then open the conversation. The lists may still be loading after a switch, so it
    /// is tried for a few seconds. (With app lock on, the lock screen stays in front until
    /// the user unlocks; the conversation is there behind it.)
    func openFromNotification(workspaceId: String, tag: String, scope: String, token: String = "") async {
        var (workspaceId, scope) = (workspaceId, scope)
        #if os(macOS)
        // Clicked with every window closed (the app runs on in the menu bar): bring one back.
        MacFocus.ensureMainWindow()
        #endif
        // A redacted notification (app lock, previews off) carries only a token: resolved
        // once the app is unlocked, and an unknown one just leaves the app open.
        if !token.isEmpty {
            for _ in 0..<240 where AppLock.shared.isLocked { try? await Task.sleep(for: .milliseconds(250)) }
            guard !AppLock.shared.isLocked, let target = realtime.target(forToken: token) else { return }
            (workspaceId, scope) = (target.workspaceId, target.scope)
        }
        guard scope.hasPrefix("channel:") || scope.hasPrefix("dm:") else { return }
        let wanted = workspaces.first(where: { $0.id == workspaceId && !workspaceId.isEmpty })
            ?? workspaces.first(where: { !tag.isEmpty && $0.wakeTag == tag })
        // (Not waited for: its host may be out of reach, and the conversation is on this device.)
        if let wanted, wanted.id != current?.id, !wanted.isSignedOut { Task { await activate(wanted) } }
        #if os(macOS)
        NSApp.activate(ignoringOtherApps: true)
        #endif
        let opens = wanted?.id ?? current?.id
        for _ in 0..<40 {
            if let opens, chatModel?.spacesWorkspaceId == opens, current?.id == opens, chatModel?.open(scope: scope) == true { return }
            try? await Task.sleep(for: .milliseconds(250))
        }
    }

    /// Who is in each server's voice room (build 47; `VoiceRoster`, fed by `voice_state`).
    @Published var voiceRoster = VoiceRoster()
    /// The voice call this device is in, and whether its full view is up (`VoiceCallState`: the
    /// call is app state and outlives every view; the "voice connected" panel / bar shows it).
    @Published private(set) var call = VoiceCallState()
    /// The room of the call that is on (connecting, connected or failed). nil = no call.
    var activeCall: CallTarget? { call.target }
    /// The full call view (a sheet). Closing it minimizes; it never ends the call.
    var callViewShown: Bool {
        get { call.fullView }
        set { if newValue { call.openFull() } else { call.viewDisappeared() } }
    }

    /// Join a server's voice room (the Voice row; `showFull` for an answered ring). Already in
    /// it: the full view opens. In another room: the user is asked first (`pendingCallMove`).
    func joinVoice(serverId: String, showFull: Bool = false) {
        guard !serverId.isEmpty else { return }
        perform(call.join(CallTarget(serverId: serverId), workspaceId: current?.id, showFull: showFull))
    }
    /// "Move" / "Stay" in the confirmation that a join in another room asks.
    func confirmCallMove(to room: CallTarget) { perform(call.confirmMove(to: room)) }
    func cancelCallMove() { call.cancelMove() }
    /// Leave the call (every surface's red button, the system call screen, a failed call closed).
    func leaveCall() { perform(call.leave()) }
    /// The call failed while the user may not be looking: the reason is shown, or — the app not
    /// in front — the call is let go of.
    func callFailed() {
        #if os(iOS)
        perform(call.failed(appInFront: appActive))
        #else
        // (The Mac keeps running behind other apps: the reason waits in the window.)
        perform(call.failed(appInFront: true))
        #endif
    }

    private func perform(_ effect: VoiceCallState.Effect) {
        switch effect {
        case .none, .askToMove: break
        case .start(let room):
            // Locked (a call answered on the system call screen): nothing connects, and no
            // microphone opens, until the app is unlocked (the lock sink starts it then).
            if !AppLock.shared.isLocked { CallCoordinator.shared.startCall(room) }
        case .move(let room): CallCoordinator.shared.moveCall(to: room)
        case .end: callEnded()
        }
    }

    /// The call is over: disconnect now, and run what the call held off.
    private func callEnded() {
        CallCoordinator.shared.callEnded()
        #if os(iOS)
        // The call that kept this install in-band is over and the app is not in
        // front: from now on it is pushed — and the background steps a call skipped run
        // now (the cache let go, socket closed, fronts suspect).
        store.callMayHaveEnded()
        if !appActive || store.phase != .active {
            pushPhase(.background)
            realtime.suspend()
            P2PManager.shared.suspendAll()
        }
        #endif
        // A re-key the call delayed is done now.
        if appActive { Task { @MainActor in await self.checkConnection(urgent: true) } }
    }
    /// The workspace whose front carries `activeCall`.
    private var callWorkspaceId: String? { call.workspaceId }
    func callIsIn(_ workspaceId: String) -> Bool { callWorkspaceId == nil || callWorkspaceId == workspaceId }
    /// `ForegroundRule`: the front that carries a connected call with a live audio session.
    private var callFrontExempt: String? {
        #if os(iOS)
        let audioLive = CallManager.shared.audioLive
        #else
        let audioLive = false
        #endif
        return ForegroundRule.exempt(callWorkspace: activeCall == nil ? nil : callWorkspaceId,
                                     connected: CallCoordinator.shared.session?.phase == .connected, audioLive: audioLive)
    }

    /// A call that is ringing right now (from a `ring` event). iOS shows it through CallKit only;
    /// macOS shows the in-app banner.
    @Published var incomingCall: IncomingCall?
    /// A call push woke the app and more than one skwod reports a ring, with nothing to say
    /// which of them sent it: the user picks ("Who's calling?"). Never chosen for them.
    struct RingChoice: Identifiable {
        let workspaceId: String
        let skwod: String
        let ring: RingInfo
        var id: String { workspaceId + ring.ringId }
    }
    @Published var ringChoices: [RingChoice] = []
    /// The cache generation we last saw (the notification extension bumps it when it writes).
    private var seenStoreGeneration = NotificationState.storeGeneration

    /// The app is leaving the foreground: stop syncing and let go of the encrypted cache so the
    /// notification extension may use it. Everything shown so far counts as seen.
    func enterBackground() {
        #if os(iOS)
        // Tell the server we are away, then close the live socket. A socket left open is killed
        // by the system some seconds later without a word, and until the server notices it keeps
        // delivering in-band to a process that is no longer listening — no push, no wake. An
        // explicit goodbye makes this install push-wakeable immediately. (A call keeps the
        // process running in the background, and with it the socket.)
        // (A call that failed is over: it keeps nothing running behind.)
        if CallCoordinator.shared.session?.phase == .failed { leaveCall() }
        if activeCall == nil { realtime.suspend() }
        // (A call carries on in the background: its connection is still watched.)
        stopInboxSync(keepWatch: activeCall != nil)
        if let w = current { NotificationState.setHighWater(Int64(Date().timeIntervalSince1970 * 1000), workspaceId: w.id) }
        NotificationState.publicFallback = P2PManager.publicFallback
        seenStoreGeneration = NotificationState.storeGeneration
        // Last: the client goes, and with it the lock (kept only under a live call); the fronts are
        // SUSPECT until proved ours on the way back. Nothing that is still on its way — a dial, an
        // activation, the reconnect loop — puts a client up from here.
        store.enteredBackground()
        #endif
    }

    /// In front: the cache may be held again, from now on (not once some task gets to run).
    func becameActive() {
        store.becameActive()
        if !appActive { setActive(true) }
        scheduleRecovery(fresh: true)
        guard store.needsActivation, !foregroundQueued else { return }
        foregroundQueued = true
        Task { await enterForeground() }
    }
    private var foregroundQueued = false

    // MARK: The safety net (`ForegroundRecovery`)

    private var recoveryTask: Task<Void, Never>?
    private var recoveryAttempts = 0

    /// In front: look, a little later, whether the skwod on screen has what it needs (a client with
    /// its cache, its lists read through it), and put up what is missing — through `activate`, as
    /// every other way does. `fresh`: the app has just come to the front (the tries start again).
    func scheduleRecovery(fresh: Bool) {
        if fresh { recoveryAttempts = 0 }
        guard recoveryTask == nil else { return }
        recoveryTask = Task { [weak self] in
            // Bounded however it goes: a minute of looking at most.
            for _ in 0..<12 {
                guard let self else { return }
                try? await Task.sleep(for: .seconds(ForegroundRecovery.delay(attempt: self.recoveryAttempts)))
                let state = self.recoveryState()
                let action = ForegroundRecovery.decide(state)
                if action == .nothing { break }
                if action == .wait { continue }
                self.recoveryAttempts += 1
                Log.app.notice("foreground recovery: \(String(describing: action), privacy: .public) (try \(self.recoveryAttempts, privacy: .public))")
                switch action {
                case .activate: if let w = self.current, !w.isSignedOut { await self.activate(w) }
                case .reloadLists: await self.chatModel?.loadIfNeeded(retry: true)
                case .nothing, .wait: break
                }
            }
            self?.recoveryTask = nil
        }
    }

    private func recoveryState() -> ForegroundRecovery.State {
        #if os(iOS)
        let inFront = store.phase == .active && UIApplication.shared.applicationState == .active
        #else
        let inFront = true
        #endif
        var shown = ForegroundRecovery.Bound.none
        if let b = bound, let w = current, b.workspaceId == w.id {
            shown = b.cacheOpen || b.pin == .failed ? .open : .withoutCache
        }
        let listsRead = bound.map { chatModel?.listsRead(workspaceId: $0.workspaceId, turn: $0.turn) ?? false } ?? false
        return ForegroundRecovery.State(
            inFront: inFront, restoring: restoring,
            signedIn: session != nil && stopped == nil, activating: isConnecting, bound: shown,
            listsMounted: chatModel != nil && !AppLock.shared.isLocked, listsLoading: chatModel?.isLoadingLists ?? false,
            listsRead: listsRead, attempts: recoveryAttempts)
    }

    /// A call was answered on the system's call screen: with the app not in front, the client is
    /// put up for it now (`StoreLifecycle`).
    func callAnswered() {
        guard store.callAnswered(), let w = current, !w.isSignedOut else { return }
        Task { await activate(w) }
    }

    /// Back in the foreground: take the cache back (waiting briefly for the extension to finish),
    /// and if the extension wrote to it meanwhile, re-open it so we never work from stale state.
    func enterForeground() async {
        foregroundQueued = false
        #if os(iOS)
        // (Queued before the app was sent away again: not in front after all.)
        guard store.phase == .active else { return }
        // Every front is suspect until proved ours (since `StoreLifecycle.becameActive`, before this
        // ran) — but the one carrying a live call, which is challenged at once all the same (and is
        // suspect if that fails).
        if let exempt = callFrontExempt, case .moved = await P2PManager.shared.ensureFront(key: exempt, callActive: true),
           let w = current, w.id == exempt, !w.isSignedOut {
            RawSink.cancel(base: LiveBase.url(liveBinding, for: w.id))
            realtime.disconnect()
            await activate(w)
        }
        guard store.phase == .active else { return }
        if let activating, activating.mayBind, store.holds(activating) {
            // Begun since we are back (or by this very return): it proves its front, and does all of
            // what follows. One from before has proved nothing: it starts over.
            if !store.begunInThisFront(activating), let w = current, !w.isSignedOut { await activate(w) }
            return
        }
        if let w = current, !w.isSignedOut {
            // The extension may have used the cache while we were away — or may be using it
            // right now. The client was taken down (a call's was kept, with the lock): `activate`
            // waits for the lock (asking the extension to yield) and opens the cache anew.
            if store.needsActivation || NotificationState.storeGeneration != seenStoreGeneration {
                seenStoreGeneration = NotificationState.storeGeneration
                await activate(w)
                return
            }
            if inboxTask == nil || inboxTask?.isCancelled == true { startInboxSync() }
        }
        #endif
        // iOS: back from the background (a real event). macOS: the scene is made active on
        // every window focus — not a reason to replace anything on its own.
        #if os(iOS)
        await connectionMayHaveChanged(trigger: .foreground)
        #else
        await connectionMayHaveChanged(trigger: .windowFocus)
        #endif
    }

    /// Attach the workspace's own encrypted cache to a client, restoring its engine or registering a
    /// fresh device. Each workspace has an independent cache key in the Keychain.
    /// `token`: exactly what this client presents (`WireRule`; "" = nothing).
    private func bind(_ w: Workspace, base: String, token: String) async {
        // Drop the previous client first so two clients never hold the same cache at once.
        // This bind's turn. A later bind, or anything that takes the client down, ends it: after
        // every suspension below a superseded bind stops, discards `c` and assigns nothing —
        // and what it does assign is under `w.id`, the workspace THIS call was given.
        let turn = binding.begin()
        if base == Self.offlineBase { offlineTurn = turn }
        let c = SkwodClient(baseUrl: base, token: token)
        // Build 52: a rotation whose answer is outstanding: a password change or reset sends its key.
        c.setRotationKey(key: w.rotationKey)
        // A nil key means the Keychain read failed transiently (NOT "no key exists") — attaching
        // would register a fresh device and orphan the real cache. Retry briefly (launch-time
        // keychain hiccups clear fast), then come back cache-less; the next activate retries.
        //
        // The cache is opened ONLY while this process holds the cross-process lock. If the
        // notification extension has it (it was decrypting a push), it is asked to yield and
        // we wait for it; without the lock nothing is opened — two processes advancing the
        // same ratchets would corrupt the sessions.
        //
        // A cache file that will not open under its key is moved aside by the core (returns false).
        // A cache that could not be opened AT ALL (I/O, a lock) throws: then nothing may be
        // registered — a device made now would be forgotten at the next launch.
        let opening = CacheOpening(
            lock: store.lock,
            isCurrent: { self.binding.isCurrent(turn) },
            key: { Keychain.cacheKeyHex(for: w.id) },
            lease: { c.cacheLease() },
            attach: {
                #if DEBUG
                StoreLockTrace.note("app_holds_lock")
                #endif
                // The cache file is device-only data: never in an iCloud / Finder backup (it holds the
                // identity key; a restored copy on another device would be a clone of this one).
                SharedContainer.excludeCacheFromBackup(forWorkspace: w.id)
                _ = try await c.attachCache(path: self.cachePath(for: w), keyHex: $0)
            })
        switch await opening.run() {
        case .open: break
        case .superseded: return
        case .closed:
            // Not in front (any more): nothing is put up and nothing is said. `enterForeground`.
            return
        case .noKey:
            deviceId = nil
            _ = binding.commit(turn, workspaceId: w.id, client: c, cacheOpen: false)
            return
        case .busy:
            deviceId = nil
            _ = binding.commit(turn, workspaceId: w.id, client: c, cacheOpen: false)
            Log.app.error("cache lock not available; not opening the cache")
            enqueueNotice(SecurityAlert(
                title: "Still finishing a notification",
                message: "Skwod was decrypting a notification in the background and hasn't finished. Your messages will appear in a moment."))
            Task { [weak self] in
                try? await Task.sleep(for: .seconds(3))
                guard let self, self.current?.id == w.id, self.deviceId == nil else { return }
                await self.activate(w)
            }
            return
        case .failed:
            deviceId = nil
            _ = binding.commit(turn, workspaceId: w.id, client: c, cacheOpen: false)
            enqueueNotice(SecurityAlert(
                title: "Couldn't open this skwod's data",
                message: "Skwod could not open the encrypted data it keeps for \(w.displayName) on this device, so nothing was set up or changed. Quit and open Skwod again; if this keeps happening, restart the device."))
            return
        }
        // (Again now that the file certainly exists: the first open creates it.)
        SharedContainer.excludeCacheFromBackup(forWorkspace: w.id)
        #if DEBUG
        E2E.cacheOpened()
        #endif
        if let resetAt = await c.cacheWasReset(), await c.kvGet(key: "cache.resetTold") != String(resetAt) {
            await c.kvSet(key: "cache.resetTold", value: String(resetAt))
            if binding.isCurrent(turn) { enqueueNotice(SecurityAlert(
                title: "This device's data could not be read",
                message: "The encrypted data Skwod kept for \(w.displayName) on this device would not open, so it was set aside and this device starts again. Link it from another device or restore with your recovery key to get your messages back.")) }
        }
        guard binding.isCurrent(turn) else { return }
        // The invite pinned this server's identity key: the sealed-sender trust root is only
        // accepted if that key signed it (set before anything is sent or received).
        if let pinned = w.pinnedKey {
            do {
                try await c.setPinnedServerKey(serverPublicB64: pinned)
            } catch {
                // The pin could not be applied. Carrying on would mean accepting whatever key the
                // server presents (trust on first use) for a skwod we HAVE a pin for — so stop:
                // no device is registered and nothing encrypted happens until this is resolved.
                guard binding.isCurrent(turn) else { return }
                deviceId = nil
                _ = binding.commit(turn, workspaceId: w.id, client: c, cacheOpen: true, pin: .failed)
                enqueueNotice(Self.pinNotice)
                return
            }
        }
        // What this device calls itself (sealed to the account's own devices), before it registers.
        await c.setDeviceLabel(name: DeviceLabel.suggested)
        // A build-45 server refuses a session bound to no device everything but linking,
        // restoring and binding once the account has a device. Bind it to this install BEFORE
        // the client goes up and anything else asks the server for something (lists, the
        // socket, push). `false`: not a device yet — registering, completing a link and
        // restoring bind by themselves. Removed / superseded: `routeDeviceState` below shows
        // it. Unreachable: the inbox loop binds before its next sync (`bindSession` is cheap
        // once it succeeded).
        if binding.isCurrent(turn), !liveBase.isEmpty {
            do { _ = try await c.bindSession() } catch {
                Log.app.info("session not bound yet: \(String(describing: error), privacy: .public)")
            }
        }
        guard binding.isCurrent(turn) else { return }
        // Up, in one step, as `w.id`'s — or not at all.
        guard binding.commit(turn, workspaceId: w.id, client: c, cacheOpen: true, pin: .applied(key: w.pinnedKey)) else { return }
        guard base != Self.offlineBase else {
            // Nobody to ask yet: what this device knows by itself.
            await routeDeviceState()
            if binding.isCurrent(turn) { await loadSecurityActivity() }
            return
        }
        await settleIn(turn)
    }

    /// The client that was put up offline is given its way to the host. It stays up throughout —
    /// what is being read or written goes on — and its pin is applied, and its session bound, before
    /// anything of it asks the host for something. Otherwise it was not: `.notThisOne` (also when the
    /// core could not bind it there — it then keeps its offline way) is bound anew; `.pinFailed`
    /// reaches nobody.
    private func goOnline(_ up: BoundClient<SkwodClient>, _ w: Workspace, base: String, token: String) async -> GoOnline<SkwodClient>.Outcome {
        let outcome = await GoOnline(
            up: up, pinned: w.pinnedKey,
            isCurrent: { self.bound?.client === up.client && self.bound?.turn == up.turn && self.liveRecord(w) != nil },
            goOnline: { client, pinned in
                do { _ = try await client.goOnline(baseUrl: base, token: token, pinnedServerKey: pinned) } catch {
                    Log.app.info("not online yet: \(String(describing: error), privacy: .public)")
                    throw error
                }
            },
            isPinError: { if case CoreError.Invalid = $0 { return true } else { return false } },
            renew: { self.binding.renew() }, failPin: { self.binding.failPin() }).run()
        switch outcome {
        case .online(let turn): await settleIn(turn)
        case .pinFailed: enqueueNotice(Self.pinNotice)
        case .notThisOne, .superseded: break
        }
        return outcome
    }

    private static let pinNotice = SecurityAlert(
        title: "Couldn't verify this skwod",
        message: "The server identity saved for this skwod could not be loaded, so Skwod can't check that it is talking to the right server. Nothing was sent. Try again; if this keeps happening, leave this skwod and join again with a fresh invite.")

    /// A client is up that can ask its host: where this install stands, and what it was told.
    private func settleIn(_ turn: Int) async {
        await routeDeviceState(registerIfNew: true)
        guard binding.isCurrent(turn) else { return }
        await confirmRemovalIfFlagged()
        guard binding.isCurrent(turn) else { return }
        await surfaceSecurityNotices()
        guard binding.isCurrent(turn) else { return }
        await loadSecurityActivity()
    }

    /// Read where this install stands with the account and show the matching screen. Called
    /// after binding and after any typed failure (`DeviceRemoved`, `DeviceSuperseded`,
    /// `RecoveryPending`). `registerIfNew`: an install with no device registers one (which is
    /// what tells us the account already has devices: `LinkRequired`).
    func routeDeviceState(registerIfNew: Bool = false) async {
        // What the client says is written only while it is still the bound one: a bind that
        // was superseded (a switch, a sign-out) must not set this workspace's device state.
        guard let c = client, let asked = bindTicket() else { return }
        let state = await c.deviceState()
        guard holds(asked) else { return }
        #if DEBUG
        E2E.sawDeviceState(state)
        #endif
        switch state {
        case .active:
            let id = await c.currentDeviceId()
            guard holds(asked) else { return }
            deviceId = id
            // (A removal the server announced stays on screen until the core has asked.)
            if !removalFlagged { stopped = nil }
            recoveryWaiting = false
            needsDeviceLink = false
        case .removed, .superseded:
            deviceId = nil
            stopped = state == .removed ? .removed : .superseded
            stopInboxSync()
        case .recoveryPending:
            deviceId = nil
            stopped = nil
            recoveryWaiting = true
        case .unregistered:
            deviceId = nil
            stopped = nil
            guard registerIfNew else { return }
            // Fresh device — or a device upgrading from the pre-libsignal protocol (builds ≤ 40),
            // which keeps its history + space keys but registers a brand-new identity.
            do {
                let id = try await c.registerDevice()
                guard holds(asked) else { return }
                deviceId = id
            } catch _ where !holds(asked) {
                return
            } catch CoreError.UpdateRequired(let detail) {
                hostNewerWorkspaceId = current?.id
                Log.app.info("register refused, update required: \(detail, privacy: .public)")
            } catch CoreError.LinkRequired {
                // A session token alone can't add a device: link it, restore it, or reset.
                needsDeviceLink = true
            } catch CoreError.ResetPending(let detail) {
                resetPending = detail
            } catch CoreError.DeviceLimit(let detail) {
                enqueueNotice(SecurityAlert(title: "Too many devices", message: detail.isEmpty
                    ? "This account already has the most devices it can have. Remove one from another device (Profile → Encryption → Devices), then try again." : detail))
            } catch {
                // Offline, or the server is not answering: the next activate tries again.
            }
            if deviceId != nil { needsDeviceLink = false }
        }
    }

    /// A typed failure from the core that means "this install is not the device any more" (or
    /// not yet): re-read the state and show its screen. Returns true if `error` was one.
    @discardableResult
    func routeIfDeviceError(_ error: Error) async -> Bool {
        switch error {
        case CoreError.DeviceRemoved, CoreError.DeviceSuperseded, CoreError.RecoveryPending:
            await routeDeviceState()
            return true
        default:
            return false
        }
    }

    /// This install was removed from the account, or stopped because the account was restored
    /// elsewhere. Drives `DeviceStoppedView` in place of the app.
    enum StoppedState: Equatable { case removed, superseded }
    @Published var stopped: StoppedState? {
        // Not a device of the account any more: nothing of it, a call included, goes on.
        didSet { if stopped != nil { leaveCall() } }
    }
    /// A restore onto this install is waiting (an approval, the PIN, or the hold). Drives
    /// `RecoveryWaitingSheet`.
    @Published var recoveryWaiting = false
    /// The account PIN is being asked for (a reset, or a waiting restore).
    @Published var pinPrompt: PinPrompt?
    /// Restores of this account waiting for THIS device to approve or block them, oldest
    /// first. One prompt at a time; never answered automatically.
    @Published var recoveryRequests: [RecoveryRequest] = []
    #if DEBUG
    /// A screen put up by the `show:<name>` hook (E2EAccountHooks).
    @Published var e2eSheet: String?
    #endif
    /// What happened to the restore request the user just answered.
    @Published var recoveryOutcome: RecoveryOutcome?
    /// Why the recovery-key flow is up (nil = not shown).
    @Published var recoveryKeyPrompt: RecoveryKeyReason?
    /// The persistent list behind Profile → Encryption → Security activity (newest first).
    @Published var securityActivity: [SecurityEvent] = []
    /// The workspace whose stored Security activity `securityActivity` was built on (nil: not
    /// read — nothing may be written over the stored log).
    var activityReadFor: String?
    /// The workspace whose events `securityActivity` is showing.
    var activityShownFor: String?
    /// Events logged while the stored log could not be read or written, per workspace.
    var activityWaiting: [(workspaceId: String, event: SecurityEvent)] = []
    /// Reports sealed to this account as the skwod's owner (`Reports`).
    @Published var reports: [AbuseReport] = []
    /// Device names for notices (device id → name), from the last `listDevices`.
    var deviceNames: [String: String] = [:]

    /// A device reset was requested for this account and is in its 7-day hold (the detail says
    /// until when). Drives `ResetPendingSheet`.
    @Published var resetPending: String?

    /// A person's name for a notice: what the contact book shows for them (the DM's name is
    /// the server's claim and is only handed to that rule) — never the raw server name.
    private func name(of userId: String) -> String {
        contacts.authorLabel(userId, claimedName: chatModel?.dms.first(where: { $0.peerUserId == userId })?.name)
    }

    /// Pull pending security notices out of the core and queue EVERY one of them (never just the
    /// first). Called after binding and on every inbox tick, so nothing is silent. Notices about
    /// a contact are also written by the core as a persistent row in that contact's conversation.
    func surfaceSecurityNotices() async {
        guard let client, let noticesOf = bound?.workspaceId else { return }
        for n in await client.takeSecurityNotices() {
            // Someone waiting to join is a list to work through, not an interruption: it shows
            // in the members view ("Waiting to join") with a badge on the members button.
            if n.kind == "join_request" {
                if let serverId = n.serverId { await waiting.refresh(serverId: serverId) }
                continue
            }
            // A restore of this account without the recovery key is waiting for one of its
            // devices: a prompt of its own, showing the request's code. Never auto-answered.
            if n.kind == "recovery_requested" {
                noteRecoveryRequest(n)
                continue
            }
            // Build 49: one of our own devices (a newly linked one) asks for what it is missing.
            if n.kind == "sibling_state_requested" {
                Task { await SiblingSync.share(self) }
                continue
            }
            // A device of ours was just linked: hand it the contact book and the avatars, and
            // send my avatar again so it can read it (it cannot decrypt the one sent before).
            if n.kind == "device_linked" {
                Task { await SiblingSync.share(self); await avatars.resendMine() }
            }
            if let alert = SecurityAlert.from(kind: n.kind, userId: n.userId, deviceId: n.deviceId,
                                              wasVerified: n.wasVerified, serverId: n.serverId, name: name(of:),
                                              deviceName: deviceNames[n.deviceId], workspaceId: noticesOf) {
                // Every notice is an alert AND a row in Security activity.
                await logSecurity(kind: n.kind, title: alert.title, message: alert.message, atMs: Int64(n.atMs))
                // "Save a new recovery key" opens the flow itself; the notice is not one more OK.
                if n.kind == "recovery_key_needed" {
                    if recoveryKeyPrompt == nil { recoveryKeyPrompt = .needed }
                    continue
                }
                // A repeated key change for the same contact is one alert (`enqueueNotice` drops an
                // equal one still queued or up), and any open banner is redrawn for the new set.
                if n.kind == "identity_changed" {
                    NotificationCenter.default.post(name: .skwodIdentityChanged, object: n.userId)
                }
                enqueueNotice(alert)
            }
        }
        await maybePromptForRecoveryKey()
        // Build 49: what our other devices handed over; and, on a newly linked device, ask once.
        await SiblingSync.drain(self)
        await SiblingSync.requestIfNeeded(self)
    }

    /// The launch restore, run once however many times it is asked for. It runs in a task of its
    /// own: the view that asks for it (the splash) can go away — the app lock coming up, the scene
    /// rebuilt — and that cancels the view's task, not the restore. (Cancelled, its waits stopped
    /// waiting and spun; and the splash asking again started a second restore beside the first.)
    private var restoreTask: Task<Void, Never>?

    /// Restore persisted workspaces at launch and open the last-active one (no network sign-in).
    func restore() async {
        if let restoreTask { return await restoreTask.value }
        let task = Task { @MainActor in await self.runRestore() }
        restoreTask = task
        await task.value
    }

    private func runRestore() async {
        defer { restoring = false }
        #if os(macOS)
        // If this Mac has hosted before, bring its local server back up first so the host's own
        // account (which connects via stable localhost) works immediately — the tunnel is separate.
        await HostManager.shared.ensureLocalServerRunning()
        #endif
        #if os(iOS)
        // A push can start the app on a phone nobody has unlocked since it was restarted: what is
        // stored cannot be read yet, and "unreadable" is not "signed in nowhere".
        // And "readable" is the keychain's answer, not the system's word on protected data: the
        // two can disagree for a moment at unlock, and reading then gave "no skwods" — the log-in
        // screen until the app was closed. A list that stays unreadable once the data is
        // available (one that will not decode) is given up on after a few seconds, as before.
        var unreadableWhileAvailable = 0
        while WorkspaceStore.loadIfReadable() == nil, unreadableWhileAvailable < 5 {
            if UIApplication.shared.isProtectedDataAvailable { unreadableWhileAvailable += 1 }
            try? await Task.sleep(for: .seconds(1))
        }
        #endif
        // Nothing a skwod answers (member lists, limits, profiles) is written to the system's
        // on-disk URL cache, which is not encrypted with anything of ours: responses are kept
        // in memory only, and what an earlier build left on disk is removed.
        URLCache.shared.removeAllCachedResponses()
        URLCache.shared = URLCache(memoryCapacity: 4 * 1024 * 1024, diskCapacity: 0)
        Keychain.migrateLegacyItems()
        // Each cache key gets the class the settings call for right now (`KeyAccess`; in place):
        // readable after first unlock only where the notification extension may decrypt for a
        // banner — so a notification on a locked phone can say who and what.
        Keychain.reclassify()
        for w in WorkspaceStore.load() { _ = SharedContainer.cachePath(forWorkspace: w.id) }
        AttachmentPrefetch.shared.cancelAll(); AttachmentCache.wipe(); MusicPreviewAudio.clear()   // decrypted attachment copies never survive a relaunch
        StreamedUpload.sweepStaged()   // nor does plaintext staged for an upload
        workspaces = WorkspaceStore.load()
        // What must hold before the first unlock after a restart — "every skwod is muted until
        // then" — is kept where it can be read then (`MuteFlagStore`). And nothing about
        // conversations stays in the shared plist.
        MuteFlagStore.settle(signedInWorkspaceIds: workspaces.filter { !$0.isSignedOut }.map(\.id))
        NotificationState.dropConversationLabelsIfUnused()
        // Screen security is on for a new install; an existing one keeps what it had.
        PrivacySettings.settleDefaults(hasWorkspaces: !workspaces.isEmpty)
        #if os(macOS)
        await HostManager.shared.attach(self)   // the local server may have had to move to another port
        #endif
        dropDeadDuplicates()
        // …and on every load.
        let checked = Workspace.revalidatingNames(workspaces)
        if checked != workspaces { workspaces = checked; WorkspaceStore.save(workspaces) }
        guard !workspaces.isEmpty else { return }
        var target = workspaces.first(where: { $0.id == WorkspaceStore.currentId }) ?? workspaces[0]
        // A skwod whose session ended is not where the app opens when another one is signed in:
        // its tile says "Log in again" instead of the whole app becoming a log-in screen.
        if target.isSignedOut, let live = workspaces.first(where: { !$0.isSignedOut }) { target = live }
        // The app opens as soon as what this device has is up; the host is reached behind it.
        let opening = Task { [target] in await activate(target) }
        var ended = false
        Task { await opening.value; ended = true }
        while !ended, bound == nil { try? await Task.sleep(for: .milliseconds(30)) }
    }

    /// A signed-out copy of a skwod + account that also has a signed-in entry (made by an older
    /// build joining the same host twice) leaves the LIST. Its files stay on disk; the signed-in
    /// entry is untouched.
    private func dropDeadDuplicates() {
        let drop = WorkspaceDedupe.droppableAtLaunch(workspaces.map(\.dedupeEntry))
        guard !drop.isEmpty else { return }
        workspaces.removeAll { drop.contains($0.id) }
        WorkspaceStore.save(workspaces)
        Log.app.info("dropped \(drop.count, privacy: .public) signed-out duplicate skwod entr(y/ies)")
    }

    /// Remember what a skwod calls itself (its oldest server's name) as the entry's name, so the
    /// rail and headers stop showing the generic "My skwod". Never over a name the user set, and
    /// only a name that passes `SkwodNameRule` (cleaned, capped, not a look-alike of another
    /// entry's name or a reserved label). The host key is shown beside it regardless.
    func learnName(_ learned: String, for workspaceId: String) {
        guard let w = workspaces.first(where: { $0.id == workspaceId }), w.nameSetByUser != true, w.nameFromHost != true else { return }
        let others = workspaces.filter { $0.id != workspaceId }.map(\.displayName)
        guard let n = SkwodNameRule.acceptLearned(learned, otherNames: others), w.name != n else { return }
        var updated = w
        updated.name = n
        store(updated)
    }

    /// The skwod's name as its owner set it on the host (build 46; an older host answers 404 and
    /// nothing changes). Cleaned and checked like any learned name; a name the user set wins.
    func refreshInstanceName() async {
        guard let w = current, !w.isSignedOut, let token = session?.token,
              let base = URL(string: liveBase), !liveBase.isEmpty else { return }
        var req = URLRequest(url: base.appendingPathComponent("api/instance/name"))
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        guard let (data, resp) = try? await RawSink.data(for: req),
              (resp as? HTTPURLResponse)?.statusCode == 200,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              var fresh = workspaces.first(where: { $0.id == w.id }), fresh.nameSetByUser != true else { return }
        let others = workspaces.filter { $0.id != w.id }.map(\.displayName)
        if let raw = obj["name"] as? String, let accepted = SkwodNameRule.acceptLearned(raw, otherNames: others) {
            guard fresh.name != accepted || fresh.nameFromHost != true else { return }
            fresh.name = accepted
            fresh.nameFromHost = true
        } else if fresh.nameFromHost == true {
            // The owner cleared it (or it no longer passes): back to the address-derived name.
            fresh.name = Workspace.defaultName(for: fresh.server)
            fresh.nameFromHost = nil
        } else {
            return
        }
        store(fresh)
    }

    /// The owner sets the skwod's name on the host (signed by this device through the core).
    /// Returns a sentence when it failed.
    func setInstanceName(_ raw: String) async -> String? {
        guard client != nil else { return "Not connected — try again in a moment." }
        return await InstanceNameSetter.set(raw, app: self)
    }

    /// "Rename…" on this device: the user's own label for a skwod (the skwod itself has no name
    /// the server keeps — `/api/instance/identity` carries only its id and key).
    func renameLocally(_ workspaceId: String, to raw: String) {
        guard var w = workspaces.first(where: { $0.id == workspaceId }) else { return }
        let cleaned = String(String.UnicodeScalarView(raw.unicodeScalars.filter { !WaitingTrust.isInvisible($0) }))
            .split(whereSeparator: \.isWhitespace).joined(separator: " ").prefix(SkwodNameRule.maxLength)
        if cleaned.isEmpty {
            w.name = Workspace.defaultName(for: w.server); w.nameSetByUser = nil
        } else {
            w.name = String(cleaned); w.nameSetByUser = true
        }
        store(w)
    }

    /// Entries that are the same skwod and account as another entry (the rail offers to remove one).
    var duplicateWorkspaceIds: Set<String> { WorkspaceDedupe.duplicated(workspaces.map(\.dedupeEntry)) }

    /// "Remove this duplicate": the record leaves this device's list and its session is revoked.
    /// Keys, cache and messages on disk are not deleted. Only for an entry that HAS a duplicate.
    func removeDuplicate(_ w: Workspace) async {
        guard duplicateWorkspaceIds.contains(w.id) else { return }
        if !w.isSignedOut { endSession(w, base: w.id == current?.id ? liveBase : nil, ending: [w]) }
        let wasCurrent = current?.id == w.id
        workspaces.removeAll { $0.id == w.id }
        WorkspaceStore.save(workspaces)
        if wasCurrent, let next = workspaces.first(where: { !$0.isSignedOut }) ?? workspaces.first {
            await activate(next)
        }
    }

    /// Make `w` the active workspace (binding its client + cache). For a p2p host this dials the
    /// host by key first; if it can't be reached the workspace still opens on its local cache and
    /// a background task keeps trying.
    func activate(_ w: Workspace) async {
        // The stored record decides, never a stale copy: one signed out meanwhile is activated
        // as signed out (log-in), one removed is not activated at all.
        guard var w = workspaces.first(where: { $0.id == w.id }) else { return }
        reconnectTask?.cancel()
        let activation = store.begin()
        activating = activation
        defer { if activating == activation { activating = nil } }
        if current?.id != w.id {
            // What the previous workspace's lists still have to write is written through ITS
            // client, while that client is still up — not dropped with it.
            await chatModel?.flushConversations()
            // A later activate started meanwhile: that one decides where the app goes.
            guard store.holds(activation) else { return }
        }
        // The previous workspace's client goes BEFORE `current` changes: until `bind` there is
        // no client at all, rather than workspace A's client under workspace B's name.
        if current?.id != w.id {
            dropClient(); waiting.reset(); contacts.reset()
            // Nothing of the previous workspace stays reachable under the new one's name: not
            // its base URL (the new session token must never be sent there), and not its live
            // socket (its events must never be handled as the new workspace's).
            liveBinding = nil
            liveCredential = nil
            stopInboxSync()
            realtime.disconnect()
        }
        current = w
        WorkspaceStore.currentId = w.id
        if w.isSignedOut {
            // The server ended this session earlier: nothing to bind. The root shows log-in.
            stopInboxSync()
            realtime.disconnect()
            dropClient()
            deviceId = nil
            liveBinding = nil
            signedOut = SignedOutNotice(workspaceId: w.id, name: w.displayName, address: w.server)
            return
        }
        // Not in front (a wake, a call that rings): where the app is has been settled, and nothing is
        // dialed or opened for it. In front again, or a call answered, it is activated.
        guard activation.mayBind else { return }
        // The host is dialed from now on; meanwhile what this device has is put up without it: the
        // messages can be read, and what is written is queued (a dial that fails takes 8 s).
        let target = w
        let dial = Task { await resolveBase(for: target) }
        // (One whose pin could not be applied is made anew.)
        if bound?.pin == .failed { dropClient() }
        if bound?.workspaceId != w.id {
            await bind(w, base: Self.offlineBase, token: "")
            guard store.holds(activation), current?.id == w.id else { return }
            if bound?.workspaceId == w.id { Task { await chatModel?.loadIfNeeded() } }
            if bound?.pin == .failed { return staysUnverified() }
        }
        var base = await dial.value
        // A later activate started meanwhile, or the app was sent away: that one binds, or
        // `enterForeground`. (Here and after every await below.)
        guard store.holds(activation), current?.id == w.id else { return }
        // Build 51: through a p2p front the stored token is SIGNED IN to the front at every bind
        // (also the first bind after updating from 0.50: no new log-in) and everything of the
        // app presents the credential it hands out instead; a token older than a week is swapped
        // for a fresh one first. No credential: nothing is bound to the front (offline, and the
        // reconnect loop tries again) — never the token itself.
        var credential: String?
        if let b = base {
            let armed = await arm(w.id, base: b, rotate: true)
            guard store.holds(activation), current?.id == w.id else { return }
            if let armed {
                credential = armed.credential
                w = armed.workspace
                current = w
            } else {
                // Signed out or removed meanwhile; or no sign-in right now: offline.
                guard let stored = workspaces.first(where: { $0.id == w.id }), !stored.isSignedOut else { return }
                w = stored
                base = nil
            }
        }
        guard liveRecord(w) != nil else { return }
        // Exactly what this bind presents: the credential through a front, the token to https,
        // nothing to the offline base.
        let wire = base.flatMap { WireRule.of(baseIsFront: isFront($0), credential: credential, token: w.token) }
        if base != nil, wire == nil { base = nil }
        liveBinding = base.map { LiveBase(workspaceId: w.id, url: $0) }
        liveCredential = credential.map { LiveBase(workspaceId: w.id, url: $0) }
        var upOffline = bound.flatMap { $0.workspaceId == w.id && $0.cacheOpen && $0.turn == offlineTurn ? $0 : nil }
        if let up = upOffline, let base, await goOnline(up, w, base: base, token: wire ?? "") == .notThisOne { upOffline = nil }
        if upOffline == nil { await bind(w, base: base ?? Self.offlineBase, token: base == nil ? "" : (wire ?? "")) }
        // Superseded while binding (another activate, a sign-out, leaving): that bind put nothing
        // up, and what follows must not run for `w` against no client or another workspace's.
        guard store.holds(activation), bound?.workspaceId == w.id, liveRecord(w) != nil else { return }
        // Its pin could not be applied: it asks nobody anything — no sync, no socket — and its messages
        // can be read. (The notice said so; the next activation tries again.)
        if bound?.pin == .failed { return staysUnverified() }
        let mine = bound?.turn
        // The sidebar waited for this workspace's own client (`ChatModel.loadIfNeeded`).
        await chatModel?.loadIfNeeded()
        guard bound?.workspaceId == w.id, bound?.turn == mine, liveRecord(w) != nil else { return }
        // The server may have ended this session while the app was closed (expired, revoked from
        // another device, account removed). That is "signed out", not "unreachable".
        if base != nil, await endIfHostEnded(w) { return }
        guard bound?.workspaceId == w.id, bound?.turn == mine, liveRecord(w) != nil else { return }
        signedOut = nil
        startInboxSync()
        if let base, let wire {
            // Live relay: instant presence flips + message notifications for this workspace —
            // presenting exactly what the bind presents.
            realtime.mentionWorkspaceId = w.id
            realtime.configure(baseUrl: base, token: wire, userId: w.userId, status: effectiveStatus)
            await avatars.loadIfNeeded()
            await refreshServerCreatePermission()
            await refreshInstanceName()
        } else {
            realtime.disconnect(keepingPresence: true)
            scheduleReconnect(w)
        }
        await refreshEntitlement()
    }

    private func staysUnverified() {
        liveBinding = nil
        liveCredential = nil
        stopInboxSync()
        realtime.disconnect()
        Task { await chatModel?.loadIfNeeded() }
    }

    /// The base URL to talk to `w` through right now, or nil if it can't be reached.
    private func resolveBase(for w: Workspace) async -> String? {
        #if os(macOS)
        // This Mac's own server gets the session only once it has proven it is the child this
        // app started — never whatever else may be listening on that loopback port.
        if w.nodeId == nil { return await HostManager.shared.gatedBase(w.server) }
        #endif
        guard let nodeId = w.nodeId else { return w.server }
        // The front dialed by the log-in screen becomes this workspace's (one per host+account).
        P2PManager.shared.adopt(nodeId: nodeId, as: w.id)
        if var base = await connectWithPatience(nodeId: nodeId, key: w.id) {
            // A front still SUSPECT (back from the background) is proved ours — or re-keyed —
            // before anything is bound to it.
            if isFrontSuspect(baseUrl: base) {
                _ = await P2PManager.shared.ensureFront(key: w.id, callActive: activeCall != nil)
                guard let now = P2PManager.shared.liveBase(for: w.id), !isFrontSuspect(baseUrl: now) else { return nil }
                base = now
            }
            return base
        }
        // The host also has a domain (VPS). That address is only ever one the host itself signed
        // (`checkAddressRecord`, learned over the pinned p2p connection — never an invite's
        // `?u=`), it must prove the pinned key FOR THAT ADDRESS, and switching to it is the
        // user's call: https exposes this device's IP address to the server's network path in a
        // way the p2p transport does not, so it is never automatic.
        if let fallback = w.fallbackURL, (w.addressTs ?? 0) > 0, let pinned = w.pinnedKey, await proves(fallback, pinned) {
            if fallbackApproved.contains(w.id) { return fallback }
            // Asked once per launch per skwod; the reconnect loop must not nag.
            guard fallbackAsked.insert(w.id).inserted else { return nil }
            enqueueNotice(SecurityAlert(
                title: "Can't reach \(w.displayName) directly",
                message: "The host isn't answering on its direct (peer-to-peer) address. It also has a web address, \(fallback), which has proved it is the same skwod. Connect through that instead? Your messages stay end-to-end encrypted either way.",
                action: .useFallback(workspaceId: w.id)))
        }
        return nil
    }

    /// Dial a p2p host, but don't make the app wait on a host that isn't answering: after
    /// `patience` seconds the caller carries on offline (cached history, "Host is offline") while
    /// the same dial keeps going in the background and is picked up by the reconnect loop.
    private func connectWithPatience(nodeId: String, key: String, patience: Double = 8) async -> String? {
        if let live = P2PManager.shared.liveBase(for: key, nodeId: nodeId) { return live }
        var finished = false
        Task { @MainActor in
            _ = try? await P2PManager.shared.connect(nodeId: nodeId, key: key)
            finished = true
        }
        let deadline = Date().addingTimeInterval(patience)
        while Date() < deadline, !finished {
            try? await Task.sleep(for: .milliseconds(150))
        }
        return P2PManager.shared.liveBase(for: key, nodeId: nodeId)
    }

    /// Keep dialing an unreachable p2p host (5 s → 10 s in front, → 60 s in the background:
    /// `ReconnectWait`) until it answers or the user switches away; then re-activate so the
    /// client, realtime and push all bind to the live URL.
    private func scheduleReconnect(_ w: Workspace) {
        reconnectTask?.cancel()
        reconnectTask = Task { [weak self] in
            var delay = ReconnectWait.first
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(delay))
                guard !Task.isCancelled, let self, self.current?.id == w.id, self.liveBase.isEmpty else { return }
                if await self.resolveBase(for: w) != nil {
                    guard !Task.isCancelled else { return }
                    // (Not in this task: `activate` cancels it.)
                    Task { await self.activate(w) }
                    return
                }
                delay = ReconnectWait.next(after: delay, inFront: self.inFront)
            }
        }
    }

    /// Build 52: the app is in front AND active (macOS: its window has focus). Drives the
    /// reconnect waits here, in the socket and in the core (`ReconnectWait`), and how often the
    /// connection is probed (`SessionHealthRule.probeDue`).
    private(set) var inFront = true
    /// Build 52: the connection strip's measured height (`ConnectionStripLayout`).
    @Published var connectionStripHeight: CGFloat = 0
    func setInFront(_ active: Bool) {
        guard active != inFront else { return }
        inFront = active
        realtime.inFront = active
        p2pSetInFront(inFront: active)
    }

    /// The app came to the foreground or the network changed: nudge the transport, and if the
    /// active host was unreachable, try again now instead of waiting out the backoff.
    func connectionMayHaveChanged(trigger: UrgencyRule.Trigger = .networkChange) async {
        // Back in front: the front is proved ours (or re-keyed) BEFORE anything is sent.
        if trigger == .foreground, let w = current, w.nodeId != nil, !w.isSignedOut {
            if case .moved = await P2PManager.shared.ensureFront(key: w.id, callActive: activeCall != nil), current?.id == w.id {
                RawSink.cancel(base: LiveBase.url(liveBinding, for: w.id))
                realtime.disconnect()
                await activate(w)
            }
        }
        await P2PManager.shared.networkChanged()
        guard let w = current else { return }
        if LiveBase.url(liveBinding, for: w.id).isEmpty {
            if !checkingConnection, !isConnecting { await activate(w) }
        } else if await checkConnection(urgent: UrgencyRule.isUrgent(trigger)) == .healthy {
            // The front answered: only the socket may have gone stale meanwhile.
            realtime.reconnectNow()
        }
        // Whatever arrived while the app was away, asleep or offline (`catchUp`; coalesced
        // with the one the socket coming up asks for).
        catchUp()
    }

    /// Build 51: is the front the active workspace is bound through still usable? Checked in
    /// process (`P2PManager.checkHealth`): a host that does not answer gets a fresh connection
    /// BEHIND the same front (paced in the core) — the base URL, the client, the socket, push
    /// and an active call's LiveKit URL all stay as they are; a listener the OS took away comes
    /// back (`ensureFront`). Only in the rare case the front had to move is the workspace bound
    /// again (`activate`). Returns true when it re-bound. One check at a time.
    /// What a connection check came to.
    enum CheckResult { case healthy, rebound, busyOrFailed }

    @discardableResult
    func checkConnection(urgent: Bool, userAsked: Bool = false) async -> CheckResult {
        guard let w = current, !w.isSignedOut, w.nodeId != nil, !checkingConnection else { return .busyOrFailed }
        let bound = LiveBase.url(liveBinding, for: w.id)
        guard !bound.isEmpty, bound != w.fallbackURL else { return .busyOrFailed }
        checkingConnection = true
        defer { checkingConnection = false }
        // A call may only delay a re-key; a front that is not proved is suspect meanwhile.
        switch await P2PManager.shared.checkHealth(key: w.id, urgent: urgent, userAsked: userAsked,
                                                   callActive: activeCall != nil) {
        case .moved:
            guard current?.id == w.id else { return .busyOrFailed }
            // What is still in flight to the old URL is cut; everything is bound again.
            RawSink.cancel(base: bound)
            realtime.disconnect()
            await activate(w)
            return .rebound
        case .unchanged:
            // The front is gone (closed elsewhere, or another host now) or has moved under another
            // check: bind again.
            if P2PManager.shared.liveBase(for: w.id, nodeId: w.nodeId) != bound, current?.id == w.id {
                RawSink.cancel(base: bound)
                await activate(w)
                return .rebound
            }
            return FrontProof.isHealthy(.proved, maySend: RawSink.allows(bound)) ? .healthy : .busyOrFailed
        case .unproved:
            // Asked again soon (a re-key delayed by a call, a check that was running).
            if proofRetry == nil {
                proofRetry = Task { @MainActor in
                    try? await Task.sleep(for: .seconds(3))
                    self.proofRetry = nil
                    if self.appActive || self.activeCall != nil { await self.checkConnection(urgent: true) }
                }
            }
            return .busyOrFailed
        }
    }
    private var proofRetry: Task<Void, Never>?
    private var checkingConnection = false

    /// Relays are off and there has been no direct way to the host for a while (`DirectOnlyRule`).
    @Published private(set) var cannotReachDirectly = false
    private var directOnly = DirectOnlyRule()
    private func noteReachability() {
        let w = current.flatMap { $0.nodeId != nil && !$0.isSignedOut ? $0 : nil }
        let shows = directOnly.note(workspace: w?.id, usable: connection.isUsable, relaysOff: !P2PManager.publicFallback, now: Date())
        if shows != cannotReachDirectly { cannotReachDirectly = shows }
    }

    /// "Turn on" in the notice above (asked for, and confirmed).
    func useRelayWhenNeeded() async {
        P2PManager.publicFallback = true
        NotificationState.publicFallback = true
        cannotReachDirectly = false
        await reconnectAfterTransportSettingChange()
    }

    /// "Retry" on the "Host is offline" banner: dial now, not when the backoff says.
    func retryConnection() async {
        guard let w = current, !w.isSignedOut else { return }
        if LiveBase.url(liveBinding, for: w.id).isEmpty {
            reconnectTask?.cancel()
            await activate(w)
        } else {
            await checkConnection(urgent: true, userAsked: true)
        }
    }

    /// The relay setting changed: every connection is replaced under the new setting BEHIND
    /// its front (turning relays off closes the relayed ones at once, in the core); nothing is
    /// re-bound. If the active workspace was offline, it is dialed under the new setting.
    func reconnectAfterTransportSettingChange() async {
        guard await P2PManager.shared.applyRelaySetting() else {
            // Fail closed: nothing stays connected under a setting that could not be applied.
            realtime.disconnect()
            liveBinding = nil
            liveCredential = nil
            enqueueNotice(SecurityAlert(
                title: "Disconnected",
                message: "Skwod couldn't confirm that relayed connections were closed, so it disconnected from every host. Close Skwod and open it again to reconnect without a relay."))
            return
        }
        guard let w = current, !w.isSignedOut else { return }
        if LiveBase.url(liveBinding, for: w.id).isEmpty {
            reconnectTask?.cancel()
            await activate(w)
        } else {
            realtime.reconnectNow()
            catchUp()
        }
    }

    /// Whether I may create servers in this skwod (host-only + grantable). Defaults open until
    /// checked so an un-bootstrapped/open instance behaves normally.
    @Published var canCreateServers = true
    /// Whether I am this skwod's instance owner (the host) — gates owner-only management UI.
    @Published var isInstanceOwner = false

    func refreshServerCreatePermission() async {
        guard let token = session?.token, let base = URL(string: serverURL), !serverURL.isEmpty else { return }
        var req = URLRequest(url: base.appendingPathComponent("api/instance/can-create-servers"))
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        guard let (data, resp) = try? await RawSink.data(for: req),
              (resp as? HTTPURLResponse)?.statusCode == 200,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        canCreateServers = obj["can_create"] as? Bool ?? true
        isInstanceOwner = obj["is_owner"] as? Bool ?? false
        #if os(macOS)
        // Ownership of THIS Mac's own server has now been claimed → the one-time owner setup code is
        // dead server-side, so drop the plaintext `.join-code` stash it was mirrored in.
        if isInstanceOwner, HostManager.shared.hasHostedBefore, current?.server == HostManager.localURL {
            HostManager.shared.clearSetupCode()
        }
        #endif
    }

    /// Run a periodic inbox sync while this workspace is active: as a host it fulfills members'
    /// provision requests (auto-join case); for anyone it installs relayed keys. Idempotent + cheap.
    /// Also heartbeats presence (~once a minute) so members lists can show who's online.
    private var rebindPacer = RebindPacer()
    private let connectionWatch = ConnectionWatch()

    /// Build 52: the sync stops, and the connection watch with it (it probed and re-dialed a
    /// workspace that was signed out, removed or taken down). `keepWatch`: a call goes on.
    func stopInboxSync(keepWatch: Bool = false) {
        inboxTask?.cancel()
        if !keepWatch { connectionWatch.stop() }
    }
    private func startInboxSync() {
        inboxTask?.cancel()
        // The indicator and the health probe run on their own: a sync pass can wait half a minute
        // for a host that has gone, and "Reconnecting…" does not wait with it. A dead connection is
        // replaced instead of shown as "Reconnecting…" until a relaunch.
        connectionWatch.start { [weak self] tick in
            guard let self, let w = self.current, w.nodeId != nil, !w.isSignedOut else { return }
            #if os(iOS)
            guard ConnectionWatch.looks(appActive: self.appActive, inBackground: UIApplication.shared.applicationState == .background,
                                        callActive: self.activeCall != nil) else { return }
            #endif
            await P2PManager.shared.refresh(key: w.id)
            self.noteReachability()
            if SessionHealthRule.probeDue(tick: tick, reconnecting: P2PManager.shared.quality[w.id] == .reconnecting,
                                          inFront: self.inFront || self.activeCall != nil) {
                await self.checkConnection(urgent: false)
            }
        }
        inboxTask = Task { [weak self] in
            var tick = 0
            var failures = 0
            while !Task.isCancelled {
                // One pass is one client, its bind and its workspace — taken together, here: what is
                // asked through it is applied to nothing else.
                if let self, let asked = self.bound, let workspace = self.current, asked.workspaceId == workspace.id,
                   let me = self.session?.userId {
                    let client = asked.client
                    // The mailbox (DMs, keys, provision requests) is synced when the server says
                    // something is in it (`sealed` → `syncMailbox`) and when the socket comes up;
                    // this is the slow safety net behind those: every 30 s, or right away while
                    // there is no live socket to tell us.
                    if tick % 6 == 0 || !self.realtime.isLive {
                        var bound = false
                        do {
                            // Bound before anything else (a bind that could not reach the
                            // server at launch is done here; a no-op once it has been).
                            bound = try await client.bindSession()
                            _ = try await client.processControlInbox(myUserId: me)
                            failures = 0
                            self.rebindPacer.succeeded(workspace.id)
                            if self.hostNewerWorkspaceId == workspace.id { self.hostNewerWorkspaceId = nil }
                            await self.drainDmEvents()
                            await self.surfaceSecurityNotices()
                        } catch {
                            let stillOurs = { !Task.isCancelled && self.bound?.client === client && self.bound?.turn == asked.turn && self.current?.id == workspace.id }
                            guard stillOurs() else { return }
                            // Removed, superseded, or a restore still waiting: its screen is up.
                            if await self.routeIfDeviceError(error) { return }
                            guard stillOurs() else { return }
                            failures += 1
                            // What the refusal means (`SessionRefusal`): never a silent sign-out,
                            // never a wipe. Only the host's confirmed 401 about the current token
                            // ends the session (`endIfHostEnded`), and then for this skwod only,
                            // with its log-in screen saying so.
                            var updateRequired = false, replaced = false
                            if case CoreError.UpdateRequired = error { updateRequired = true }
                            if case CoreError.SignInReplaced = error { replaced = true }
                            let signedOut = updateRequired ? false : await self.endIfHostEnded(workspace, asked: asked)
                            guard signedOut || stillOurs() else { return }
                            let decision = SessionRefusal.decide(.init(
                                errorText: String(describing: error), updateRequired: updateRequired,
                                sessionSignedOut: signedOut, isRegisteredDevice: self.deviceId != nil,
                                bindSucceeded: bound))
                            Log.app.info("sync refused: \(String(describing: decision), privacy: .public)")
                            switch SyncFailureRule.step(signedOut: signedOut, deviceStopped: decision == .deviceStopped, signInReplaced: replaced) {
                            case .signedOut:
                                return
                            case .rebind:
                                // Local (nothing was sent): bind again — this workspace, if this
                                // client is still the one bound. Backing off, capped.
                                if let wait = self.rebindPacer.next(workspace.id) {
                                    Task { @MainActor in
                                        try? await Task.sleep(for: .seconds(wait))
                                        guard self.bound?.client === client, self.current?.id == workspace.id, self.liveRecord(workspace) != nil else { return }
                                        await self.activate(workspace)
                                    }
                                    return
                                }
                            case .deviceStopped:
                                await self.routeDeviceState()
                            case .other:
                                switch decision {
                                case .updateApp:
                                    failures = 0
                                    self.hostNewerWorkspaceId = workspace.id
                                case .linkDevice:
                                    self.needsDeviceLink = true
                                case .signedOut, .deviceStopped, .bindThenRetry, .transient:
                                    break
                                }
                            }
                        }
                    }
                    if tick % 12 == 0 { await self.heartbeatPresence(periodic: true) }
                    if tick % 6 == 0 { await self.refreshPrimaryChannel() }
                    if tick % 12 == 6 { await self.checkAddressRecord() }
                    // Seed everyone's presence app-wide (~30s) so every surface — DM rows, people
                    // strip, member lists — has dots, not just views that poll for themselves.
                    if tick % 6 == 3 { await self.pollPresence() }
                    tick += 1
                }
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    /// The status I present to others (persisted; "offline" = invisible).
    var myStatus: String {
        get { UserDefaults.standard.string(forKey: "skwod.myStatus") ?? "online" }
        set {
            UserDefaults.standard.set(newValue, forKey: "skwod.myStatus")
            Task { await heartbeatPresence() }
        }
    }

    /// Whether the app is in the foreground. When it isn't, this device says nothing about the
    /// account: closing its socket (`Realtime.suspend`) is what takes it offline, at once, when no
    /// other device of the account is connected (`PresenceAnnounce`).
    var appActive = true
    private var effectiveStatus: String? { PresenceAnnounce.status(active: appActive, chosen: myStatus) }

    /// Called from the scene-phase observer as the app enters foreground/background.
    func setActive(_ active: Bool) {
        appActive = active
        realtime.appActive = active
        if active { Task { await heartbeatPresence() } } else { realtime.sendPresence(nil) }
    }

    /// Fetch every subscribed server's member statuses and seed the realtime store, so presence
    /// dots render on all surfaces even before (or without) a live socket event.
    func pollPresence() async {
        guard let token = session?.token, !serverURL.isEmpty, let base = URL(string: serverURL) else { return }
        var statuses: [String: String] = [:]
        let askedAt = PresenceClock.now
        for sid in realtime.subscribedServerIds where !sid.isEmpty && sid != "demo" {
            var req = URLRequest(url: base.appendingPathComponent("api/servers/\(sid)/members"))
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            guard let (data, resp) = try? await RawSink.data(for: req),
                  (resp as? HTTPURLResponse)?.statusCode == 200,
                  let parsed = try? JSONDecoder().decode(PresenceMemberList.self, from: data) else { continue }
            for m in parsed.members { statuses[m.userId] = m.status }
        }
        if statuses.isEmpty { realtime.presenceUnheard() } else { realtime.seedPresence(statuses, askedAt: askedAt) }
    }

    /// Say my current status: over the socket, or (without one) to the server's API. `periodic`:
    /// the once-a-minute repeat, which a live socket does by itself (`Realtime.startPing`).
    func heartbeatPresence(periodic: Bool = false) async {
        guard let status = periodic ? PresenceAnnounce.periodic(active: appActive, chosen: myStatus) : effectiveStatus else { return }
        if !periodic { realtime.sendPresence(status) }
        guard !realtime.isLive else { return }
        guard let token = session?.token, !serverURL.isEmpty, let base = URL(string: serverURL) else { return }
        var req = URLRequest(url: base.appendingPathComponent("api/profiles/me/status"))
        req.httpMethod = "PUT"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["status": status])
        _ = try? await RawSink.data(for: req)
    }

    /// Adopt a session just obtained from the skwod at `address`: create/replace its workspace,
    /// persist, activate. `liveBase` is the URL the session was obtained through (the https
    /// address itself, or this launch's loopback proxy for a p2p host) — used here only to read
    /// and pin the server's identity; it is never stored.
    /// `pairedLocalId`: a device that paired by QR (build 48) already set up its cache under this
    /// id; a new workspace for it must use the same one.
    func signIn(_ s: AuthSession, address: SkwodAddress, liveBase: String, pairedLocalId: String? = nil) async {
        // Pin the server's cryptographic identity (the E2EE trust root hangs off it).
        let identity = try? await fetchServerIdentity(baseUrl: liveBase)
        // The instance id is the SERVER's string, and for a new skwod it becomes the workspace
        // id — a cache FILE name. Only a plain id is kept or matched against; anything else
        // (`../`, a slash, something long) is as if the server had reported none. The core's
        // `safe_instance_id` is the one rule (Android and the core apply the same); the plain
        // check after it only keeps a value that is a plain id as given.
        let reportedInstanceId = WorkspaceIdRule.acceptedInstanceId(identity.map { safeInstanceId(raw: $0.instanceId) })
        let stored = address.stored
        // Reuse an existing workspace's stable localId when this is really the same skwod (matched by
        // host key, instance identity, or the old url-hash for pre-pinning installs) so its
        // cache/keys survive.
        //
        // A p2p node id is authenticated by the transport, so a node-id match is proof on its own.
        // Anything else (instanceId, url slug) is just a claim an impostor can echo, so it only
        // counts when this address proves possession of that workspace's pinned key. Otherwise a
        // malicious host claiming another skwod's instanceId would inherit that skwod's local
        // keys/cache and overwrite its pinned trust root.
        var existing: Workspace?
        if let nodeId = address.nodeId, let byNode = workspaces.first(where: { $0.nodeId == nodeId }) {
            existing = byNode
        } else if let claimed = workspaces.first(where: {
            (reportedInstanceId != nil && $0.instanceId == reportedInstanceId) || $0.id == Workspace.slug(for: stored)
        }) {
            // Never cross-match a p2p address onto a different p2p skwod. (A p2p skwod reached
            // through its https address IS the same skwod once its pinned key is proven: before
            // build 46 that made a second entry for it.)
            let crossesNode = claimed.nodeId != nil && address.nodeId != nil && claimed.nodeId != address.nodeId
            let proven: Bool
            if let pinned = claimed.pinnedKey {
                proven = await proves(liveBase, pinned)
            } else {
                proven = false
            }
            existing = (proven && !crossesNode) ? claimed : nil
        }
        // The same skwod, but a DIFFERENT account than the one whose keys and messages this
        // device keeps for it (it signed out — the data stays — and someone else logs in): that
        // account gets a store of its own. Its session must never open the other's cache.
        let sameSkwod = existing
        if let other = existing, other.userId != s.userId {
            existing = workspaces.first(where: { $0.userId == s.userId && $0.id != other.id
                && (($0.nodeId != nil && $0.nodeId == other.nodeId) || ($0.instanceId != nil && $0.instanceId == other.instanceId)) })
        }
        // An unproven newcomer must never take a localId an existing workspace already uses.
        let takenIds = Set(workspaces.filter { $0.id != existing?.id }.map { $0.id })
        var localId = existing?.localId ?? pairedLocalId ?? reportedInstanceId ?? Workspace.slug(for: stored)
        if existing == nil && (takenIds.contains(localId) || !WorkspaceIdRule.isSafe(localId)) { localId = UUID().uuidString.lowercased() }
        // A key that was pinned STAYS pinned. `existing` is only ever set on proof (the p2p
        // node id authenticated by the transport, or a pinned-key challenge above), so what this
        // login presents can never replace the pin of a workspace it did not prove.
        // A p2p skwod logged into through its https address keeps its p2p address (the key is
        // its identity); the https one is not stored from a login.
        let keepsP2P = address.nodeId == nil && existing?.nodeId != nil
        var w = Workspace(server: keepsP2P ? existing!.server : stored, userId: s.userId, token: s.token, expiresAt: s.expiresAt,
                          name: existing?.name ?? Workspace.defaultName(for: stored),
                          localId: localId, instanceId: existing?.instanceId ?? sameSkwod?.instanceId ?? reportedInstanceId,
                          pinnedKey: existing?.pinnedKey ?? sameSkwod?.pinnedKey ?? identity?.serverPublic)
        w.tokenIssuedAt = Int64(Date().timeIntervalSince1970 * 1000)
        signedOut = nil
        if case .p2p(let nodeId, _) = address {
            w.nodeId = nodeId
            // Never from the invite's `?u=` (anyone can write one into a link): only what the
            // host's signed address record told us earlier.
            w.fallbackURL = existing?.fallbackURL ?? sameSkwod?.fallbackURL
        } else if keepsP2P, let existing {
            w.nodeId = existing.nodeId
            w.fallbackURL = existing.fallbackURL
        }
        w.addressTs = existing?.addressTs ?? sameSkwod?.addressTs
        w.wakeTag = existing?.wakeTag
        w.nameSetByUser = existing?.nameSetByUser
        w.nameFromHost = existing?.nameFromHost
        // Replace any existing workspace for the same skwod (re-login / moved).
        workspaces.removeAll { $0.id == w.id }
        workspaces.append(w)
        workspaces = Workspace.revalidatingNames(workspaces)
        WorkspaceStore.save(workspaces)
        // Remember the address (no secrets, no join code) so it survives sign-out for a one-tap
        // log back in.
        KnownServerStore.remember(address: stored, name: w.displayName)
        w = workspaces.last!
        await activate(w)
    }

    // MARK: Sessions

    /// Set while the active workspace has no session because the server ended it. The log-in
    /// screen says so and is prefilled with the skwod's address.
    struct SignedOutNotice: Equatable {
        let workspaceId: String; let name: String; let address: String
        /// The user signed out (as opposed to the server ending the session).
        var byUser = false
    }
    @Published var signedOut: SignedOutNotice?

    /// Tokens are rotated about once a week.
    private static let tokenMaxAgeMs: Int64 = 7 * 24 * 60 * 60 * 1000

    /// What a workspace presents now: its stored record and (through a front) its credential.
    struct Armed { let workspace: Workspace; let credential: String? }
    private let arming = SerialByKey()

    /// Sign the STORED record of `workspaceId` in to the front at `base` (nothing to do for an
    /// https server) and, with `rotate`, swap a token older than a week for a fresh one. One at a
    /// time per workspace: overlapping activates, ring checks and rotations see each other's
    /// result. The fresh token is persisted before anything else can fail. Nil: signed out or
    /// removed, or no sign-in right now — never a reason to drop the stored token.
    private func arm(_ workspaceId: String, base: String, rotate: Bool) async -> Armed? {
        // (The wait is bounded; what was started is not cut short, and nothing overtakes it.)
        await arming.run(workspaceId, deadline: .seconds(45)) { [self] in
            var session: P2pSession?
            let front = isFront(base)
            if front {
                guard let w = workspaces.first(where: { $0.id == workspaceId }),
                      let s = P2PManager.shared.session(for: w.id, nodeId: w.nodeId), s.baseUrl() == base else { return nil }
                session = s
            }
            let flow = ArmFlow<Workspace>(
                stored: { self.workspaces.first { $0.id == workspaceId && !$0.isSignedOut } },
                isStored: { self.liveRecord($0) != nil },
                signIn: { await session?.signIn(token: $0.token) },
                rotate: { await self.rotatedIfDue($0, base: base, presenting: $1) },
                rotateToken: { await session?.rotateToken(credential: $0, token: $1.token) ?? false },
                clear: { _ = await session?.clearCredential(credential: $0) })
            return await flow.run(throughFront: front, rotating: rotate).map { Armed(workspace: $0.record, credential: $0.credential) }
        }
    }

    /// The ONE way a session ends because of what the server answered: the core confirmed that
    /// the host refused the current token (twice, over the connection itself), and what was asked
    /// is still what is bound and stored. Anything else keeps the token.
    @discardableResult
    private func endIfHostEnded(_ w: Workspace, asked: BoundClient<SkwodClient>? = nil) async -> Bool {
        guard let mine = asked ?? bound, mine.workspaceId == w.id else { return false }
        let confirmed = await mine.client.sessionState() == .signedOut
        guard !Task.isCancelled,
              SignOutRule.mayEnd(confirmed: confirmed,
                                 sameBind: bound?.client === mine.client && bound?.workspaceId == w.id && bound?.turn == mine.turn,
                                 sameRecord: liveRecord(w) != nil) else { return false }
        await handleSignedOut(w)
        return true
    }

    /// Swap a token older than a week for a fresh one and persist it (with its issue date).
    /// Returns the updated workspace, or nil when no rotation happened — not due, or the server
    /// could not do it right now (the old token stays in use). Only under `arm`'s lock.
    /// `presenting`: through a front, the credential to rotate with (the front injects the token).
    private func rotatedIfDue(_ w: Workspace, base: String, presenting: String? = nil) async -> Workspace? {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        var due = now - (w.tokenIssuedAt ?? 0) > Self.tokenMaxAgeMs
        #if DEBUG
        if E2E.env("SKWOD_E2E_ROTATE") == "1", !E2E.rotatedOnce { due = true }
        #endif
        guard due, !w.isSignedOut,
              let wire = WireRule.of(baseIsFront: isFront(base), credential: presenting, token: w.token) else { return nil }
        #if DEBUG
        E2E.rotatedOnce = true
        #endif
        #if os(iOS)
        // Going to the background meanwhile: let it finish (the host has rotated; the answer is
        // what must reach the Keychain).
        let hold = BackgroundHold("rotate session", system: .uikit)
        defer { hold.end() }
        #endif
        let flow = RotationFlow<Workspace>(
            storeKey: {
                if let key = self.liveRecord(w)?.rotationKey, !key.isEmpty { return key }
                let key = newRotationKey()
                guard self.liveRecord(w) != nil, let (_, saved) = self.patch(w.id, { $0.rotationKey = key }), saved else {
                    self.patch(w.id) { $0.rotationKey = nil }
                    return nil
                }
                if self.bound?.workspaceId == w.id { self.bound?.client.setRotationKey(key: key) }
                return key
            },
            ask: { key in
                guard let s = try? await rotateSession(baseUrl: base, token: wire, rotationKey: key), s.userId == w.userId else { return nil }
                return (s.userId, s.token, s.expiresAt)
            },
            // Signed out (or another token stored) meanwhile: never overwritten with this one.
            stillStored: { self.liveRecord(w) != nil },
            persist: { fresh in
                let before = self.workspaces.first { $0.id == w.id }
                guard let (record, saved) = self.patch(w.id, { $0.token = fresh.token; $0.expiresAt = fresh.expiresAt; $0.tokenIssuedAt = now; $0.rotationKey = nil }) else { return nil }
                if saved, self.bound?.workspaceId == w.id { self.bound?.client.setRotationKey(key: nil) }
                if saved { return record }
                // Not written: nothing uses it. The old token goes on (its grace), the key asks again.
                if let before { self.patch(w.id) { $0 = before } }
                return nil
            })
        switch await flow.run() {
        case .rotated(let record):
            rotationRetries[w.id] = nil
            Log.app.info("session token rotated")
            return record
        case .notDue: return nil
        case .again:
            rotateAgain(w.id, base: base)
            return nil
        }
    }
    private var rotationRetries: [String: Int] = [:]

    /// A rotation that did not come to its end is asked for again, while the old token's grace runs.
    private func rotateAgain(_ id: String, base: String) {
        let n = rotationRetries[id] ?? 0
        let waits: [Double] = [10, 30, 60]
        guard n < waits.count else { return }
        rotationRetries[id] = n + 1
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(waits[n]))
            let before = self.workspaces.first { $0.id == id }?.token
            guard self.workspaces.first(where: { $0.id == id })?.rotationKey != nil,
                  let armed = await self.arm(id, base: base, rotate: true) else { return }
            // (Through a front the credential stays; an https client holds the token itself.)
            if armed.workspace.token != before, armed.credential == nil, self.current?.id == id { await self.activate(armed.workspace) }
        }
    }

    /// Change fields of the record AS IT IS STORED NOW, and persist. Nil: there is none.
    @discardableResult
    private func patch(_ id: String, _ edit: (inout Workspace) -> Void) -> (record: Workspace, saved: Bool)? {
        guard var latest = workspaces.first(where: { $0.id == id }) else { return nil }
        edit(&latest)
        workspaces = Workspace.revalidatingNames(workspaces.map { $0.id == id ? latest : $0 })
        let saved = WorkspaceStore.save(workspaces)
        let record = workspaces.first { $0.id == id } ?? latest
        if current?.id == id { current = record }
        return (record, saved)
    }

    /// Replace the stored copy of a workspace (same id) and persist.
    private func store(_ updated: Workspace) {
        // Names are re-checked on every save: one accepted earlier may now clash.
        workspaces = Workspace.revalidatingNames(workspaces.map { $0.id == updated.id ? updated : $0 })
        WorkspaceStore.save(workspaces)
        if let c = current, let fresh = workspaces.first(where: { $0.id == c.id }) { current = fresh }
    }

    #if os(macOS)
    /// This Mac's own server had to move to another loopback port (`HostManager`): keep the
    /// owner's workspace — same id, keys, cache and pinned identity — under the new address.
    func hostAddressMoved(from old: String, to new: String) async {
        guard let w = workspaces.first(where: { $0.nodeId == nil && $0.server == old }),
              !workspaces.contains(where: { $0.server == new }) else { return }
        var moved = w
        moved.localId = w.id   // the id of an older workspace was derived from its address
        moved.server = new
        store(moved)
        KnownServerStore.forget(address: old)
        if current?.id == moved.id { await activate(moved) }
    }
    #endif

    /// The server answered 401 for `w`: its session is over. Drop the token (and nothing else —
    /// keys, cache and the pinned server identity stay), stop syncing, and show log-in. A Mac
    /// that hosts this skwod signs its owner straight back in with the login in its Keychain.
    func handleSignedOut(_ w: Workspace) async {
        // (Only the session it was about: a token stored since is kept.)
        guard let stored = workspaces.first(where: { $0.id == w.id }), !stored.isSignedOut, stored.token == w.token else { return }
        #if os(macOS)
        // The saved password goes only to the child this app started, freshly challenged.
        if stored.server == HostManager.localURL, let local = await HostManager.shared.verifiedLocalURL(),
           let saved = HostManager.shared.ownerLogin,
           let s = try? await login(baseUrl: local, username: saved.username, password: saved.password),
           s.userId == stored.userId {
            guard let (updated, _) = patch(stored.id, {
                $0.token = s.token; $0.expiresAt = s.expiresAt; $0.rotationKey = nil
                $0.tokenIssuedAt = Int64(Date().timeIntervalSince1970 * 1000)
            }) else { return }
            Log.app.info("host owner signed back in")
            if current?.id == updated.id { await activate(updated) }
            return
        }
        #endif
        var updated = stored
        updated.token = ""
        updated.expiresAt = 0
        updated.rotationKey = nil
        store(updated)
        DirectRoutes.forget(updated.id)
        // Its front injects nothing any more (and is re-armed only by a new sign-in).
        if updated.nodeId != nil { _ = await P2PManager.shared.session(for: updated.id)?.clearSession(token: stored.token) }
        Log.app.info("session ended by the server; showing log-in")
        // Found out while not in front (a push or a call woke the app), or about a skwod that
        // is not the one on screen: say so, since no log-in screen is there to say it.
        if !appActive || current?.id != updated.id {
            realtime.notify(title: "Signed out", body: "You've been signed out of \(updated.displayName) — open to sign in",
                            privacy: .personal, thread: "session", id: "signed-out-\(updated.id)")
        }
        guard current?.id == updated.id else { return }
        stopInboxSync()
        reconnectTask?.cancel()
        realtime.disconnect()
        // The cache stays on this device: what its lists still have to write is written first.
        await chatModel?.flushConversations()
        guard current?.id == updated.id else { return }
        dropClient()
        deviceId = nil
        signedOut = SignedOutNotice(workspaceId: updated.id, name: updated.displayName, address: updated.server)
    }

    /// The active workspace's wake tag, made on first use (24 characters of `[A-Za-z0-9_-]`
    /// from the system RNG) and stored with the workspace.
    func ensureWakeTag() -> String? {
        guard let w = current else { return nil }
        if let tag = w.wakeTag, !tag.isEmpty { return tag }
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")   // 64: no bias
        var bytes = [UInt8](repeating: 0, count: 24)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return nil }
        var updated = w
        updated.wakeTag = String(bytes.map { alphabet[Int($0) & 63] })
        store(updated)
        return updated.wakeTag
    }

    /// What is ringing for this device right now, on EVERY skwod it is signed in to — not just
    /// the one in view. A skwod that answers 401 is marked signed out (and says so).
    func pendingRingsEverywhere() async -> [(workspace: Workspace, ring: RingInfo)] {
        var out: [(workspace: Workspace, ring: RingInfo)] = []
        for w in workspaces where !w.isSignedOut {
            let asker: SkwodClient
            // Build 52: the token the asking client was bound (armed) with, and whether it is
            // still the bound one when the answer comes.
            let boundToken: String
            var stillBound: () -> Bool = { true }
            if w.id == current?.id, let client, clientIsOnline, !liveBase.isEmpty {
                asker = client
                boundToken = w.token
                let mine = bound
                stillBound = { [weak self] in
                    guard let mine, mine.workspaceId == w.id, mine.client === client else { return false }
                    return self?.bound?.client === mine.client && self?.bound?.turn == mine.turn
                }
            } else {
                // Another skwod: a throwaway client holding only that session — no cache, no keys.
                var base: String? = w.nodeId == nil ? w.server : nil
                #if os(macOS)
                if let plain = base { base = await HostManager.shared.gatedBase(plain) }   // own server: proven first
                #endif
                if let nodeId = w.nodeId { base = try? await P2PManager.shared.connect(nodeId: nodeId, key: w.id) }
                // Through its own front: signed in there (in turn with everything else that does),
                // presenting only the credential.
                guard let base, !base.isEmpty, RawSink.allows(base) || !isFront(base),
                      let armed = await arm(w.id, base: base, rotate: false),
                      let presenting = WireRule.of(baseIsFront: isFront(base), credential: armed.credential, token: armed.workspace.token) else { continue }
                asker = SkwodClient(baseUrl: base, token: presenting)
                boundToken = armed.workspace.token
            }
            if let rings = try? await asker.pendingRings() {
                out += rings.map { (workspace: w, ring: $0) }
            } else if SignOutRule.mayEnd(confirmed: await asker.sessionState() == .signedOut, sameBind: stillBound(),
                                         sameRecord: SignOutRule.sameSession(liveToken: workspaces.first { $0.id == w.id && !$0.isSignedOut }?.token,
                                                                             boundToken: boundToken)) {
                await handleSignedOut(w)
            }
        }
        return out
    }

    /// Ask the server whether the active workspace's session still stands — called wherever the
    /// app would otherwise conclude "unreachable".
    func checkSession() async {
        guard let w = current, !liveBase.isEmpty else { return }
        await endIfHostEnded(w)
    }

    /// Resolve an address to a base URL usable right now (dialing a p2p host if needed).
    /// Throws when the host can't be reached.
    func liveBase(for address: SkwodAddress) async throws -> String {
        switch address {
        case .https(let url):
            #if os(macOS)
            // A typed password for "This Mac" goes only to this app's own, proven server.
            guard let base = await HostManager.shared.gatedBase(url) else { throw HostError(HostReliability.notOurServer) }
            return base
            #else
            return url
            #endif
        case .p2p(let nodeId, _): return try await P2PManager.shared.connect(nodeId: nodeId)
        }
    }

    /// The workspace already joined at `address`, if any (matched by host key or stored address).
    func workspace(at address: SkwodAddress) -> Workspace? {
        workspaces.first { w in
            if let nodeId = address.nodeId { return w.nodeId == nodeId }
            return w.server == address.stored
        }
    }

    /// An invite arrived from outside the app (a tapped `skwod://` link, a scanned QR code, a
    /// pasted link). It is untrusted input: validate it, and never act on it beyond opening the
    /// right screen — joining a new skwod always needs the user to type credentials and confirm.
    func handleIncomingLink(_ raw: String) {
        guard let invite = try? InviteLink.parse(raw) else {
            securityNotice = SecurityAlert(
                title: "Not a Skwod invite",
                message: "That link isn't a valid Skwod invite, so nothing was opened. Ask your host to send it again.")
            return
        }
        if let known = workspace(at: invite.address) {
            // Already a member of this skwod: switch to it; the code (if any) joins one more of
            // its servers with the account we already have there.
            // The code is NOT acted on by the tap: a link is untrusted, and joining a server
            // (membership, key requests) is something the user confirms first.
            Task {
                if current?.id != known.id { await activate(known) }
                if let code = invite.joinCode {
                    confirmJoin = PendingJoin(code: code, skwodName: known.displayName)
                }
            }
            return
        }
        incomingInvite = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Bumped whenever `pendingJoinCode` is set while the shell is already up, so it runs the join.
    @Published var pendingJoinTick = 0

    /// A join code that arrived in a tapped link for a skwod we are already in, waiting for the
    /// user to say yes. Nothing is joined until they do.
    struct PendingJoin: Equatable { let code: String; let skwodName: String }
    @Published var confirmJoin: PendingJoin?

    /// The user confirmed the join a link asked for.
    func acceptPendingJoin() {
        guard let join = confirmJoin else { return }
        confirmJoin = nil
        pendingJoinCode = join.code
        pendingJoinTick += 1
    }

    /// The channel the inbox loop watches for host address announcements (set by ChatModel to the
    /// first joined channel). Auto-follow needs a channel to read the announcement from.
    var primaryChannelId: String?

    /// Background refresh of avatars broadcast to the primary channel.
    private func refreshPrimaryChannel() async {
        guard let client, let asked = bindTicket(), let me = session?.userId, let cid = primaryChannelId,
              let rows = try? await client.fetchChannelMessages(channelId: cid, myUserId: me) else { return }
        // Fetched from the skwod that was bound when it was asked: never filed into another's
        // avatar store after a switch.
        guard holds(asked) else { return }
        let serverId = chatModel?.spaces.first(where: { $0.channelId == cid })?.serverId
        let authority = await avatars.authority(serverId: serverId)
        guard holds(asked) else { return }
        avatars.ingest(rows, authority: authority)
    }

    /// Address moves. A new address for a skwod we already belong to is accepted ONLY as a record
    /// signed by the instance key we pinned, with a timestamp newer than the last one we accepted
    /// (`fetchAddressRecord` checks both) — never from a channel message, whoever wrote it, and
    /// never from an invite. It is fetched from the server we are connected to right now.
    ///
    /// - Classic https skwod: follow it through `reconnectIfKnown`, which still makes the NEW
    ///   address prove the pinned key (bound to that address) before any token is sent there.
    /// - p2p skwod: the record names the host's https address. It is remembered as the fallback
    ///   only when it was fetched over the p2p connection itself (the pinned channel); using it
    ///   later still needs the proof and the user's consent (`resolveBase`).
    private func checkAddressRecord() async {
        let askedBase = liveBase
        guard let w = current, !askedBase.isEmpty, let pinned = w.pinnedKey,
              let rec = try? await fetchAddressRecord(baseUrl: askedBase, pinnedServerPublicB64: pinned, lastTs: w.addressTs ?? 0)
        else { return }
        // The record was fetched for `w` as it was BEFORE the await. Write into what is stored
        // for that workspace NOW (a token rotated or a sign-out meanwhile is not undone by a
        // stale copy), and only if it is still the one on screen.
        guard current?.id == w.id, liveBase == askedBase,
              let stored = workspaces.first(where: { $0.id == w.id }), !stored.isSignedOut else { return }
        if stored.nodeId != nil {
            guard P2PManager.shared.liveBase(for: w.id) == askedBase else { return }   // not over p2p: ignore
            patch(w.id) { $0.addressTs = rec.ts; $0.fallbackURL = rec.address }
        } else {
            patch(w.id) { $0.addressTs = rec.ts }
        }
        if !w.isP2P, rec.address != w.server {
            _ = await reconnectIfKnown(.https(rec.address), liveBase: rec.address)
        }
    }

    /// Does `base` hold the private half of `pinned` — for that very address? The host app's own
    /// local server (the loopback address this Mac started it on) is the one case where a plain
    /// loopback address is provable; every other loopback address is refused by the core.
    private func proves(_ base: String, _ pinned: String) async -> Bool {
        #if os(macOS)
        if base == HostManager.localURL {
            return (try? await verifyLocalServerIdentity(baseUrl: base, pinnedServerPublicB64: pinned)) == true
        }
        #endif
        #if DEBUG
        // End-to-end runs use a bare server on this machine's loopback. The proof itself is the
        // real one (the pinned key must sign for that address); only "a loopback address may be
        // proven at all" is what this switch allows. Never in Release.
        if E2E.env("SKWOD_E2E_LOOPBACK_PROOF") == "1", base.hasPrefix("http://127.0.0.1:") {
            return (try? await verifyLocalServerIdentity(baseUrl: base, pinnedServerPublicB64: pinned)) == true
        }
        #endif
        return (try? await verifyServerIdentity(baseUrl: base, pinnedServerPublicB64: pinned)) == true
    }

    /// The display name of a known skwod served at `base` — but ONLY after proving that address
    /// holds that skwod's pinned key. instanceId alone is public and an impostor can echo it, so
    /// matching on it would let an attacker address render a trusted "you're already in X — it
    /// just moved" cue and lure credentials. Gating on proof-of-possession makes the cue trustworthy.
    func knownSkwodName(_ base: String) async -> String? {
        guard let identity = try? await fetchServerIdentity(baseUrl: base),
              let known = workspaces.first(where: { $0.instanceId != nil && $0.instanceId == identity.instanceId && !$0.isSignedOut }),
              let pinned = known.pinnedKey, await proves(base, pinned)
        else { return nil }
        return known.displayName
    }

    /// For a classic https skwod this device has a workspace for (matched by address): does `base`
    /// still prove the key pinned for it? nil when there is no such pinned workspace.
    func provesPinnedKey(for address: SkwodAddress, base: String) async -> Bool? {
        guard case .https(let url) = address,
              let w = workspaces.first(where: { $0.nodeId == nil && $0.server == url }),
              let pinned = w.pinnedKey else { return nil }
        return await proves(base, pinned)
    }

    /// True if `base` presents the instanceId of a skwod you're in but FAILS its pinned-key
    /// proof — i.e. an impostor. Used to refuse sending credentials to a spoofed address.
    func impersonatesKnownSkwod(_ base: String) async -> Bool {
        guard let identity = try? await fetchServerIdentity(baseUrl: base),
              let known = workspaces.first(where: { $0.instanceId != nil && $0.instanceId == identity.instanceId }),
              let pinned = known.pinnedKey else { return false }
        // Known instanceId but the proof does not hold → impersonation.
        return !(await proves(base, pinned))
    }

    /// Reconnect to a skwod you're ALREADY in that is now reachable at `address` — no re-login.
    /// Returns true only if the new address proves it holds the pinned key of a known skwod, so a
    /// fake "reconnect here" link pointing at an impostor is rejected. Keeps the same account,
    /// cache and keys. This is also how a member of a host that used to hand out tunnel addresses
    /// moves over to the host's `skwod://` address: one paste, no new account.
    func reconnectIfKnown(_ address: SkwodAddress, liveBase base: String) async -> Bool {
        // (A skwod this device is signed OUT of has no session to reconnect with: that one goes
        // through log-in, which then finds the same workspace — its keys and messages — again.)
        guard let identity = try? await fetchServerIdentity(baseUrl: base),
              let known = workspaces.first(where: { $0.instanceId != nil && $0.instanceId == identity.instanceId && !$0.isSignedOut }),
              let pinned = known.pinnedKey
        else { return false }
        let newNode: String? = { if case .p2p(let n, _) = address { return n } else { return nil } }()
        // The same session continues at the new address: the old front is closed here and the host
        // is told nothing (`SessionEnd.moved`).
        let flow = MoveFlow<Workspace>(
            proves: { await self.proves(base, pinned) },
            latest: { self.workspaces.first { $0.id == known.id && !$0.isSignedOut && $0.pinnedKey == pinned } },
            closeFront: {
                guard let stored = self.workspaces.first(where: { $0.id == known.id }), stored.nodeId != nil, stored.nodeId != newNode,
                      let old = P2PManager.shared.detach(key: known.id) else { return }
                await old.disconnect()
            },
            write: {
                self.patch(known.id) {
                    $0.server = address.stored
                    $0.nodeId = newNode
                    if newNode == nil { $0.fallbackURL = nil }   // (kept for p2p; never from the link's `?u=`)
                }?.record
            })
        guard let moved = await flow.run() else { return false }
        KnownServerStore.remember(address: moved.server, name: moved.displayName)
        await activate(moved)
        return true
    }

    /// Whether this build may be used. There is **no paywall in this build**: self-hosted skwods
    /// never gate, and the iOS pricing model isn't settled. The StoreKit check only exists behind
    /// the `SKWOD_PAYWALL` compilation condition, which is off by default (docs/APPLE.md).
    func refreshEntitlement() async {
        #if SKWOD_PAYWALL && os(iOS)
        #if targetEnvironment(simulator) && DEBUG
        entitled = true
        #else
        entitled = await IAP.isSubscribed()
        #endif
        #else
        entitled = true
        #endif
    }

    /// Sign out of the active skwod — and nothing else. The session token is dropped (and
    /// revoked on the server); the encrypted cache, its key and the workspace record STAY, so
    /// signing back in on this device is the same device again: no link, no restore. Deleting
    /// what this device holds is "Erase this device", a separate and explicit act.
    func leaveCurrent() {
        guard let w = current else { return }
        signOut(of: [w])
    }

    /// Sign out of one skwod (its tile's menu) — the same as `leaveCurrent` for any entry.
    func signOut(_ w: Workspace) {
        if w.id == current?.id { leaveCurrent() } else { signOut(of: [w]) }
    }

    private func signOut(of targets: [Workspace]) {
        let liveId = current?.id
        for w in targets where !w.isSignedOut {
            #if os(iOS)
            // Before the session ends: this skwod can no longer wake this install (docs/PUSH.md).
            PushManager.shared.release(w, base: w.id == liveId ? liveBase : nil)
            #endif
            endSession(w, base: w.id == liveId ? liveBase : nil, ending: targets)
            patch(w.id) { $0.token = ""; $0.expiresAt = 0; $0.rotationKey = nil }
            DirectRoutes.forget(w.id)
            HostConfirmStore.remove(HostConfirmStore.addresses(server: w.server, nodeId: w.nodeId))
        }
        AttachmentPrefetch.shared.cancelAll(); AttachmentCache.wipe(); MusicPreviewAudio.clear()   // decrypted copies never outlive the session that made them
        Log.app.info("signed out; this device's keys and messages stay")
        guard let liveId, targets.contains(where: { $0.id == liveId }) else { return }
        UnreadCenter.shared.clear()
        stopInboxSync()
        reconnectTask?.cancel()
        realtime.disconnect()
        noticeQueue.removeAll()
        securityNotice = nil
        // Signing out keeps this device's messages and lists. What the lists still had to
        // write is written through the client that has the cache open, before it is let go
        // (this function cannot wait, so the writes are handed over).
        if let leaving = bound, leaving.cacheOpen {
            let unsaved = chatModel?.takeUnsavedConversations() ?? []
            if !unsaved.isEmpty {
                let client = leaving.client
                Task { for write in unsaved { try? await client.kvWrite(key: write.key, value: write.value) } }
            }
        }
        dropClient()
        deviceId = nil
        liveBinding = nil
        stopped = nil
        recoveryWaiting = false
        needsDeviceLink = false
        recoveryRequests = []
        recoveryKeyPrompt = nil
        // Another skwod that is still signed in takes over; else the log-in screen, which
        // says where the user just signed out of and has its address filled in.
        if let next = workspaces.first(where: { !$0.isSignedOut }) {
            Task { await activate(next) }
        } else if let w = workspaces.first(where: { $0.id == liveId }) {
            current = w
            signedOut = SignedOutNotice(workspaceId: w.id, name: w.displayName, address: w.server, byUser: true)
        }
    }

    /// Sign out of everything (all workspaces).
    /// Tell the server this session is over, so the token stops working THERE too. Dropping it
    /// locally leaves it valid until it expires (and any open socket alive). Best-effort and
    /// bounded — signing out must work offline. Only a server we can reach right now is told:
    /// the live workspace, or a classic https one.
    private func revokeSession(_ w: Workspace, base: String?) {
        let live = (base?.isEmpty == false) ? base : nil
        guard let root = live ?? ((!w.isP2P && w.server.hasPrefix("https://")) ? w.server : nil),
              // Never the token to a front (or anything shaped like one): that is `endSession`'s.
              !isFrontBase(baseUrl: root), !isFrontSuspect(baseUrl: root),
              let url = URL(string: root)?.appendingPathComponent("api/auth/logout") else { return }
        var req = URLRequest(url: url, timeoutInterval: 4)
        req.httpMethod = "POST"
        req.setValue("Bearer \(w.token)", forHTTPHeaderField: "Authorization")
        // Build 52: a rotation's answer still outstanding — with its key the host also ends the
        // unused successor.
        if let key = w.rotationKey, !key.isEmpty { req.setValue(key, forHTTPHeaderField: "x-skwod-rotation-key") }
        Task.detached { _ = try? await RawSink.data(for: req) }
    }

    /// Build 51: the session of `w` ends here. Through its p2p front the host is told over the
    /// member connection itself (`P2pSession.logout`, bounded) — never through the loopback port —
    /// and the front's token is cleared before that returns; only then is the front closed. An
    /// https skwod is told as before.
    /// `ending`: every entry that ends now.
    private func endSession(_ w: Workspace, base: String?, ending: [Workspace]) {
        // Another entry of this device, which stays, uses the very same session: only this one's
        // front goes.
        let staying = workspaces.filter { kept in kept.id != w.id && !ending.contains { $0.id == kept.id } }
        guard SessionEnd.tellsHost(.signOut, token: w.token, others: staying.map(\.token)) else {
            if let s = P2PManager.shared.detach(key: w.id) { Task { await s.disconnect() } }
            return
        }
        // By what the session is bound through: an https server is told directly (its push
        // unregister is `PushManager.release`'s); a p2p front through the core.
        let boundIsFront = base.map { isFrontBase(baseUrl: $0) || isFrontSuspect(baseUrl: $0) } ?? false
        switch SignOutRoute.of(boundBase: base, boundIsFront: boundIsFront, isP2P: w.nodeId != nil) {
        case .server, .none: revokeSession(w, base: base); return
        case .front: break
        }
        // Out of the map NOW: a sign-in that follows dials its own front.
        let s = P2PManager.shared.detach(key: w.id)
        let token = w.token
        let rotationKey = w.rotationKey
        Task {
            guard let s else { return }
            #if os(iOS)
            let push = true
            #else
            let push = false
            #endif
            // The core takes and clears the token, then unregisters and logs out with it. A front
            // that held no token (never signed in here) is signed in once to say so.
            if !(await s.endSession(unregisterPush: push, timeoutMs: 4000, rotationKey: rotationKey)), !token.isEmpty, await s.signIn(token: token) != nil {
                _ = await s.endSession(unregisterPush: push, timeoutMs: 4000, rotationKey: rotationKey)
            }
            await s.disconnect()
        }
    }



    /// The encrypted cache AND its SQLite side files (`-wal`, `-shm`, `-journal`), which hold
    /// recent pages of the same data, and every copy the core set aside (`CacheFiles`).
    private func removeCache(of w: Workspace) {
        for path in CacheFiles.all(cachePath: cachePath(for: w)) {
            try? FileManager.default.removeItem(atPath: path)
        }
    }

    /// Sign out of every skwod. Like `leaveCurrent`: sessions end, this device's keys and
    /// messages stay (see there).
    func signOut() {
        signOut(of: workspaces)
        fallbackApproved.removeAll()
        entitled = nil
    }

    /// Delete everything this device holds for `w`: the encrypted cache (and its side files),
    /// the cache key, the workspace record and what the notification extension kept about it.
    /// Local only — whether the device is still on the account is decided by what was done
    /// before this (`eraseCurrentDevice`), or not at all (`forgetLocally`).
    private func deleteLocalData(of w: Workspace) {
        #if os(iOS)
        // Erase, forget, account deleted: the wake credential this skwod holds is revoked.
        PushManager.shared.release(w, base: w.id == current?.id ? liveBase : nil)
        #endif
        // (Nothing is flushed here: the cache it would be written to is what is being deleted.)
        chatModel?.forgetParked(workspaceId: w.id)
        removeCache(of: w)
        // The cache key, the mutes, and everything else kept under this skwod's id — one list
        // (`WorkspaceItems`), so nothing stored per skwod outlives it.
        WorkspaceItems.wipe(workspaceId: w.id, deleteSecret: Keychain.delete, defaults: .standard, shared: SharedContainer.defaults)
        MuteCenter.shared.forget(workspaceId: w.id)
        ReadsSync.forget(workspaceId: w.id)
        if UnreadCenter.shared.workspaceId == w.id { UnreadCenter.shared.clear() }
        UploadLimit.forget(workspace: w.id)
        realtime.forgetNotificationTargets(workspaceId: w.id)
        AttachmentPrefetch.shared.cancelAll(); AttachmentCache.wipe(); MusicPreviewAudio.clear()
        // Ciphertext waiting to upload and anything staged for it.
        StreamedUpload.removeWork(forWorkspace: w.id)
        PendingJoinStore.clear(address: w.server)
        // Signing in to this skwod again asks "Sign in to …?" again.
        HostConfirmStore.remove(HostConfirmStore.addresses(server: w.server, nodeId: w.nodeId))
        for key in SharedContainer.defaults.dictionaryRepresentation().keys where key.hasPrefix("notif.\(w.id).") {
            SharedContainer.defaults.removeObject(forKey: key)
        }
        NotificationState.forgetConversationLabels(workspaceId: w.id)
        // The one time that is readable before first unlock is settled over the skwods that
        // are left.
        MuteFlagStore.settle(signedInWorkspaceIds: workspaces.filter { !$0.isSignedOut && $0.id != w.id }.map(\.id))
        workspaces.removeAll { $0.id == w.id }
        WorkspaceStore.save(workspaces)
        guard current?.id == w.id else { return }
        stopInboxSync()
        reconnectTask?.cancel()
        realtime.disconnect()
        // (A signed-in skwod's front is closed by `endSession`, after its logout; one signed out
        // already has nothing to say.)
        if w.nodeId != nil, w.isSignedOut { let key = w.id; Task { await P2PManager.shared.disconnect(key: key) } }
        noticeQueue.removeAll()
        securityNotice = nil
        dropClient()
        deviceId = nil
        liveBinding = nil
        current = nil
        signedOut = nil
        stopped = nil
        recoveryWaiting = false
        needsDeviceLink = false
        recoveryRequests = []
        recoveryKeyPrompt = nil
        if let next = workspaces.first(where: { !$0.isSignedOut }) ?? workspaces.first {
            Task { await activate(next) }
        } else {
            WorkspaceStore.currentId = nil
        }
    }

    /// "Erase this device": take this device off the account (signed by it), then delete its
    /// cache, key and record. `asLost` erases it as LOST — never restorable, and the recovery
    /// key is retired at once. Throws when the server could not be told and `evenIfOffline`
    /// is false (the caller offers "Erase anyway (offline)").
    func eraseCurrentDevice(asLost: Bool, evenIfOffline: Bool) async throws {
        guard let w = current else { return }
        if let client {
            // Also deletes the cache file; the client is unusable afterwards.
            if asLost {
                try await client.eraseDeviceAsLost(evenIfOffline: evenIfOffline)
            } else {
                try await client.eraseDevice(evenIfOffline: evenIfOffline)
            }
        }
        endSession(w, base: liveBase, ending: [w])
        Log.app.info("this device was erased")
        deleteLocalData(of: w)
    }

    /// Remove a skwod this device is signed OUT of from the device, without the server: there
    /// is no session to tell it with. The device row stays on the account until another device
    /// removes it.
    func forgetLocally(_ w: Workspace) {
        guard w.isSignedOut else { return }
        deleteLocalData(of: w)
    }

    /// Every skwod's local data, signed in or not (factory reset, account deletion).
    private func deleteAllLocalData() {
        let liveId = current?.id
        for w in workspaces { endSession(w, base: w.id == liveId ? liveBase : nil, ending: workspaces) }
        for w in workspaces { deleteLocalData(of: w) }
        StreamedUpload.removeAllWork()
        SharedContainer.wipeSharedState()
        fallbackApproved.removeAll()
        Keychain.delete("workspaces")
        WorkspaceStore.currentId = nil
        PendingJoinStore.clearAll()
        HostConfirmStore.clearAll()
        entitled = nil
    }

    /// The account behind the active skwod was deleted on the server: nothing here can be
    /// used again, so its local data goes too.
    func accountDeleted() {
        guard let w = current else { return }
        if w.nodeId != nil {
            let (key, token) = (w.id, w.token)
            Task {
                _ = await P2PManager.shared.session(for: key)?.clearSession(token: token)
                await P2PManager.shared.disconnect(key: key)
            }
        }
        deleteLocalData(of: w)
    }

    /// Factory reset: erase EVERY trace of skwod from this Mac — the encrypted message caches, the
    /// workspace logins + cache keys + host owner login in the Keychain, all preferences, and (if this
    /// Mac hosts) the hosted skwod's server database itself. Irreversible; drops the user back to
    /// sign-in. On the host, this destroys the server for all its members.
    func wipeAllLocalData() {
        #if os(iOS)
        // Every wake registration of this device the gateway knows, known to us or not. First:
        // what proves it is this device is among the data deleted next.
        PushManager.shared.revokeEverything()
        #endif
        deleteAllLocalData()   // caches + cache-keys + workspace logins
        #if os(macOS)
        HostManager.shared.wipeHostData()   // stop + delete the hosted server database
        Keychain.delete("tunnel-token")          // left behind by builds that used a Cloudflare tunnel
        Keychain.delete(HostManager.ownerCredentialsAccount)
        #endif
        AttachmentPrefetch.shared.cancelAll(); AttachmentCache.wipe(); MusicPreviewAudio.clear()
        // Sweep any orphaned client caches, then clear the whole preferences domain.
        let appSupport = SharedContainer.privateURL
        if let files = try? FileManager.default.contentsOfDirectory(at: appSupport, includingPropertiesForKeys: nil) {
            for f in files where f.lastPathComponent.hasPrefix("skwod-") { try? FileManager.default.removeItem(at: f) }
        }
        if let domain = Bundle.main.bundleIdentifier {
            UserDefaults.standard.removePersistentDomain(forName: domain)
        }
    }
}

@main
struct SkwodApp: App {
    @StateObject private var app = AppState()
    @StateObject private var updater = Updater()
    @ObservedObject private var appLock = AppLock.shared
    @Environment(\.scenePhase) private var scenePhase
    #if os(iOS)
    // Bridges APNs token + background wakeups into PushManager (SwiftUI has no hook for these).
    @UIApplicationDelegateAdaptor(PushAppDelegate.self) private var pushDelegate
    #endif
    #if os(macOS)
    // Asks before a quit takes a hosted skwod offline; starts the server at login without a window.
    @NSApplicationDelegateAdaptor(HostAppDelegate.self) private var hostDelegate
    #endif

    var body: some Scene {
        mainWindow
        #if os(macOS)
        // Menu-bar status: the icon itself reflects whether this Mac is hosting (filled = live), and
        // the menu shows the shareable address + join code.
        MenuBarExtra {
            HostStatusMenu()
        } label: {
            HostMenuBarLabel()
        }
        .menuBarExtraStyle(.menu)
        #endif
    }

    private var mainWindow: some Scene {
        let group = WindowGroup {
            root
                .modifier(TextLookRoot())
                .environmentObject(app)
                .environmentObject(updater)
                .environment(\.typingCenter, app.typing)
                .environment(app.reads)
                .preferredColorScheme(.dark)
                .tint(.skAccent)
                .windowGlass()   // translucent macOS window — desktop shows through the glass
                // iOS: check the connected server's JSON manifest and, if behind, banner a
                // TestFlight hand-off. macOS needs nothing here: Sparkle reads the public release
                // feed on its own daily schedule (SparkleUpdater), whatever skwod is connected.
                .task(id: app.serverURL) {
                    #if os(macOS)
                    _ = SparkleUpdater.shared   // start the scheduled updater with the first window
                    #else
                    if !app.serverURL.isEmpty {
                        await updater.check(serverURL: app.serverURL)
                        // Register for push against the newly-connected server (once authed).
                        PushManager.shared.start()
                        await PushManager.shared.registerIfNeeded()
                    }
                    #endif
                }
                // A tapped `skwod://join/…` invite, or (iOS, through the applinks:skwod.io
                // associated domain) a tapped `https://skwod.io/join#…` share link. Untrusted input: validated, then only ever used
                // to open/prefill the connect screen (see `AppState.handleIncomingLink`).
                .onOpenURL { url in app.handleIncomingLink(url.absoluteString) }
                .modifier(HostSetupPresenter(app: app))   // macOS: owner setup asked for from the menu bar
                .modifier(PrivacyShield())
                #if os(iOS)
                // The screen locked (with a passcode set): away, whatever the scene says.
                .onReceive(NotificationCenter.default.publisher(for: UIApplication.protectedDataWillBecomeUnavailableNotification)) { _ in
                    app.pushPhase(.locked)
                }
                #endif
                #if os(iOS)
                // iOS: the app's phase as UIKit reports it — never only the scene's, which a
                // process the system started in the background is told late or not at all (and
                // then nothing below ran: no lock decision, no catch-up, no "in front").
                .onReceive(AppPhaseCenter.shared.$phase.dropFirst()) { phase in phaseChanged(Self.scenePhase(phase)) }
                #else
                .onChange(of: scenePhase) { _, phase in phaseChanged(phase) }
                #endif
        }
        #if os(macOS)
        // Compact titlebar: the toolbar (back/forward + centered workspace label)
        // shares the strip with the traffic lights, and no system title text competes with it.
        return group.windowResizability(.automatic).defaultSize(width: 1180, height: 820)
            .windowToolbarStyle(.unifiedCompact(showsTitle: false))
            // Standard "Check for Updates…" in the app menu, driven by Sparkle.
            .commands {
                CommandGroup(after: .appInfo) {
                    Button("Check for Updates…") { SparkleUpdater.shared.checkForUpdates() }
                }
            }
        #else
        return group
        #endif
    }

    #if os(iOS)
    private static func scenePhase(_ phase: AppPhase) -> ScenePhase {
        switch phase {
        case .active: return .active
        case .inactive: return .inactive
        case .background: return .background
        }
    }
    #endif

    /// The app went in or out of the front (iOS: `AppPhaseCenter`; macOS: the scene).
    private func phaseChanged(_ phase: ScenePhase) {
        app.setInFront(phase == .active)
        // Back in front: the network may have changed while we were away and a p2p
        // session may need to re-dial.
        #if os(iOS)
        // Away (background, or inactive for longer than a glance at Control
        // Center): the server is told, so it pushes instead of trusting the socket.
        app.pushPhase(phase == .active ? .active : phase == .background ? .background : .inactive)
        #endif
        if phase == .active {
            #if os(iOS)
            app.store.becameActive()
            #endif
            appLock.didBecomeActive(); MentionBadges.reload(); Task { await app.enterForeground() }
        }
        // Looking at a chat again: what Notification Center holds about it is read.
        if phase == .active, let topic = app.realtime.focusedTopic { app.realtime.clearDelivered(topic: topic) }
        if phase == .background { appLock.didEnterBackground(); app.enterBackground() }
        // Presence follows the CONNECTION, not window focus. On macOS, scenePhase goes
        // .inactive whenever the window loses focus — that must never read as offline
        // (it made everyone red the moment they looked at another app). On iOS, a real
        // background suspends the process and the server flips us offline when the
        // socket dies; going offline eagerly here just makes it instant.
        #if os(iOS)
        app.setActive(phase != .background)
        // Leaving the app: a good moment to tell this account's other devices what
        // was read here (`ReadsSyncRule`; best effort before the background).
        if phase == .inactive { Task { await ReadsSync.flush(app, trigger: .leftApp) } }
        #else
        // macOS: focus DOES gate notifications (a message in the focused chat while
        // you're in another app must still notify) — but never presence. Decided by
        // `MacFocus` from the app's activation and its windows, not the scene phase
        // (a closed window reports nothing more).
        #endif
    }

    /// The app lock replaces everything: while locked, none of the app is mounted (so no sheet
    /// or alert of it can be up either), only the lock screen.
    @ViewBuilder private var root: some View {
        #if DEBUG
        // The perf harness (`PerfChatHarness`) runs on a fresh simulator with no lock to answer.
        let perfHarness = E2E.env("SKWOD_SCREEN") == "perfchat"
        #else
        let perfHarness = false
        #endif
        if appLock.isLocked && !perfHarness {
            AppLockScreen(onUnlock: {})
        } else {
            unlockedRoot
        }
    }

    @ViewBuilder private var unlockedRoot: some View {
        #if DEBUG
        // Debug screen selector (for screenshots): SIMCTL_CHILD_SKWOD_SCREEN=chess etc. DEBUG-only, so
        // the mock-session entry point is compiled out of release (App Store/TestFlight) builds.
        if let screen = ProcessInfo.processInfo.environment["SKWOD_SCREEN"] {
            DebugScreen(name: screen).task { app.mockSession() }
        } else {
            liveRoot
        }
        #else
        liveRoot
        #endif
    }

    private var liveRoot: some View {
        Group {
            if app.restoring {
                SplashView().task { await app.restore() }
            } else if let stopped = app.stopped {
                // Not a device of the account any more: say so, in place of the app — also
                // when the removal has already ended the session.
                DeviceStoppedView(state: stopped)
            } else if app.session == nil {
                AuthView()
            } else {
                gated
            }
        }
        // One account sheet at a time, most pressing first (SwiftUI presents one per view).
        .sheet(item: Binding(get: { app.session != nil && !app.restoring ? app.accountSheet : nil },
                             set: { if $0 == nil { app.dismissAccountSheet() } })) { sheet in
            Group {
                switch sheet {
                case .pin(let prompt): PinEntrySheet(prompt: prompt)
                case .waiting: RecoveryWaitingSheet()
                case .setup: DeviceSetupSheet()
                case .approve(let request): RecoveryApprovalSheet(request: request)
                case .recoveryKey(let reason): RecoveryKeySheet(reason: reason)
                }
            }
            .environmentObject(app)
        }
        #if DEBUG
        .sheet(isPresented: Binding(get: { app.e2eSheet != nil }, set: { if !$0 { app.e2eSheet = nil } })) {
            E2ESheet(name: app.e2eSheet ?? "").environmentObject(app).environmentObject(app.chatModel ?? ChatModel())
        }
        #endif
        .alert(app.recoveryOutcome?.title ?? "",
               isPresented: Binding(get: { app.recoveryOutcome != nil }, set: { if !$0 { app.recoveryOutcome = nil } })) {
            Button("OK", role: .cancel) { app.recoveryOutcome = nil }
        } message: {
            Text(app.recoveryOutcome?.message ?? "")
        }
        .sheet(isPresented: Binding(get: { app.resetPending != nil && app.session != nil },
                                    set: { if !$0 { app.resetPending = nil } })) {
            ResetPendingSheet().environmentObject(app)
        }
        // An invite to a skwod we're not in yet, while already signed in elsewhere: the connect
        // form opens prefilled. (Signed out, AuthView itself picks the invite up.)
        .sheet(isPresented: Binding(get: { app.incomingInvite != nil && app.session != nil && !app.restoring },
                                    set: { if !$0 { app.incomingInvite = nil } })) {
            DismissableSheet { AuthView(onConnected: { app.incomingInvite = nil }) }
                .environmentObject(app)
        }
        // One notice at a time; dismissing it brings up the next queued one (none is dropped).
        .alert(app.securityNotice?.title ?? "",
               isPresented: Binding(get: { app.securityNotice != nil }, set: { if !$0 { app.securityNotice = nil } })) {
            if let action = app.securityNotice?.action {
                Button(action.label) { app.securityNotice = nil; app.perform(action) }
                Button("Not now", role: .cancel) { app.securityNotice = nil }
            } else {
                Button("OK", role: .cancel) { app.securityNotice = nil }
            }
        } message: {
            Text(app.securityNotice?.message ?? "")
        }
        // A tapped link carried a join code for a skwod we are already in: ask first.
        .alert("Join a server in \(app.confirmJoin?.skwodName ?? "this skwod")?",
               isPresented: Binding(get: { app.confirmJoin != nil }, set: { if !$0 { app.confirmJoin = nil } })) {
            Button("Join") { app.acceptPendingJoin() }
            Button("Cancel", role: .cancel) { app.confirmJoin = nil }
        } message: {
            Text("The link you opened contains an invite code. Joining adds you to that server with your account here and asks its host for the server's keys. Only continue if you trust where the link came from.")
        }
    }

    /// No paywall in this build. The gate below only exists when the build opts in with the
    /// `SKWOD_PAYWALL` compilation condition (off by default — docs/APPLE.md).
    @ViewBuilder private var gated: some View {
        #if SKWOD_PAYWALL && os(iOS)
        switch app.entitled {
        case .none: SplashView()
        case .some(false): PaywallView()
        case .some(true): MainView()
        }
        #else
        MainView()
        #endif
    }
}

extension BackgroundTime {
    /// iOS: UIKit's (`uikit`). The Mac suspends nothing and has no gate.
    static var platform: BackgroundTime? {
        #if os(iOS)
        return .uikit
        #else
        return nil
        #endif
    }
}

/// The account sheets the root can present — one at a time.
enum AccountSheetRoute: Identifiable, Equatable {
    case pin(PinPrompt)
    case waiting
    case setup
    case approve(RecoveryRequest)
    case recoveryKey(RecoveryKeyReason)

    var id: String {
        switch self {
        case .pin(let p): return "pin-\(p.id)"
        case .waiting: return "waiting"
        case .setup: return "setup"
        case .approve(let r): return "approve-\(r.requestId)"
        case .recoveryKey(let r): return "key-\(r.rawValue)"
        }
    }
}

extension AppState {
    /// Which account sheet is up: what blocks the device first (PIN, a waiting restore, set-up),
    /// then a restore someone is asking this device to approve, then the recovery-key flow.
    var accountSheet: AccountSheetRoute? {
        if let pinPrompt { return .pin(pinPrompt) }
        if recoveryWaiting { return .waiting }
        if needsDeviceLink { return .setup }
        if let request = recoveryRequests.first { return .approve(request) }
        if let recoveryKeyPrompt { return .recoveryKey(recoveryKeyPrompt) }
        return nil
    }

    /// The sheet on screen was dismissed by the system (swipe / Escape where allowed).
    func dismissAccountSheet() {
        switch accountSheet {
        case .pin: pinPrompt = nil
        case .waiting: recoveryWaiting = false
        case .setup: needsDeviceLink = false
        // A restore waiting for this device's answer leaves the queue only by an answer or
        // "Decide later" (the sheet cannot be swiped away). When the SYSTEM takes the sheet
        // down — a permission prompt or another alert came up over it — the request stays and
        // is shown again: the core announces each request once, so dropping it here left a
        // restore nobody on this device could approve until the app was restarted.
        case .approve: break
        case .recoveryKey(let reason):
            recoveryKeyPrompt = nil
            // Closing the first-run prompt without saving a key is "Not now": ask again in a
            // week, not at the next sync.
            if reason == .firstRun { Task { await snoozeRecoveryKeyPrompt() } }
        case nil: break
        }
    }
}

extension SecurityAlert {
    /// A persistent system row (author "__system__") as the conversation shows it, or nil if
    /// `m` is not one this build knows. `name` turns a user id into what the reader calls them.
    ///
    /// Whether a row IS a system row is the core's word (`Message.isSystem`, recorded when the
    /// core wrote it) — never the text or the author: any member can send a message that
    /// merely starts like one, and that is shown as the plain message it is.
    static func systemMessage(_ m: Message, name: (String) -> String) -> ChatMessage? {
        let tag = "\u{2}skwod/sys|"
        guard m.isSystem, let content = m.content, content.hasPrefix(tag),
              let data = String(content.dropFirst(tag.count)).data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let kind = o["kind"] as? String else { return nil }
        let userId = o["user_id"] as? String ?? ""
        let user = name(userId)
        let dev = device(o["device_id"] as? String ?? "")
        let by = (o["by_user_id"] as? String).flatMap { $0.isEmpty ? nil : name($0) }
        let wasVerified = (o["was_verified"] as? Bool) == true
        let text: String
        var row = SystemRow(kind: kind, userId: userId, icon: "lock.fill")
        switch kind {
        case "member_joined":
            // "Sam joined (let in by you)" — who approved them is the point of the row.
            text = by.map { "\(user) joined (let in by \($0 == "You" ? "you" : $0))." } ?? "\(user) joined."
            row.icon = "person.crop.circle.badge.checkmark"
        case "device_added", "new_device":
            text = "\(user) added a device (\(dev)). It was vouched for by a device of theirs you already trust."
            row.icon = "laptopcomputer.and.iphone"
        case "member_held":
            text = "\(user) is waiting to join. The server lists them as a member, but nobody you trust has let them in, so this device has not given them any keys."
            row.icon = "person.crop.circle.badge.questionmark"
            row.warning = true
            row.actionLabel = "Review"
        case "unverified_contact_device":
            text = "The server lists \(dev) for \(user), but none of their devices vouched for it. Nothing is sent to it and what it sends is held."
            row.icon = "exclamationmark.shield.fill"
            row.warning = true
            row.actionLabel = "View safety number"
        case "identity_changed":
            // Build 55: a key change is on hold for every contact, verified or not.
            text = (o["device_id"] as? String ?? "").isEmpty
                ? "\(IdentityHold.title(name: user)). Messages to and from them were put on hold until you accept or verify the new key."
                : "Someone presented a different security key for \(user)'s \(dev). Skwod refused it."
            row.icon = "exclamationmark.shield.fill"
            row.warning = (o["device_id"] as? String ?? "").isEmpty || wasVerified
            row.actionLabel = "View safety number"
        default: return nil
        }
        return ChatMessage(id: m.messageId, author: "Skwod", authorId: nil, body: text, mine: false,
                           createdAt: m.createdAt, system: row)
    }

    /// The row shown in place of a message this device could not decrypt, or nil if `m` is not
    /// one (decided by the core's flag on the row, like a system row). It reads as a muted
    /// system line; the core replaces it when the author's device sends the message again.
    static func placeholderMessage(_ m: Message, name: (String) -> String) -> ChatMessage? {
        guard m.isUndecryptable, let info = undecryptablePlaceholder(message: m) else { return nil }
        let text = placeholderText(from: name(info.fromUserId), isFinal: info.isFinal)
        let row = SystemRow(kind: "undecryptable", userId: info.fromUserId, icon: "lock.slash")
        return ChatMessage(id: m.messageId, author: "Skwod", authorId: nil, body: text, mine: false,
                           createdAt: m.createdAt, system: row)
    }

    static func placeholderText(from who: String, isFinal: Bool) -> String {
        isFinal ? "Couldn't decrypt this message" : "Couldn't decrypt this message — asking \(who) to resend"
    }

    static let systemAuthor = "__system__"
}

/// Shown while we restore a persisted session + decrypt the local cache at launch.
private struct SplashView: View {
    var body: some View {
        ZStack {
            SkwodBackground()
            VStack(spacing: 18) {
                SkwodLogoTile(size: 96)
                ProgressView().tint(.skAccent)
            }
        }
    }
}

#if DEBUG
private struct DebugScreen: View {
    let name: String
    @EnvironmentObject private var app: AppState
    var body: some View {
        switch name {
        case "chess": NavigationStack { ChessView() }
        case "whiteboard": NavigationStack { WhiteboardView() }
        #if SKWOD_PAYWALL
        case "paywall": PaywallView()
        #endif
        #if os(macOS)
        case "host": HostWizardView()
        #endif
        case "auth": AuthView()
        case "pin": RegistrationPinSheet()
        case "resetpending": ResetPendingSheet().task { app.resetPending = "reset requested — it can complete in about 7 day(s), unless one of this account's devices cancels it" }
        case "devicelink": DeviceLinkSheet()
        case "devicesetup": DeviceSetupSheet()
        case "devices": DevicesView()
        case "erase": EraseDeviceSheet()
        case "recoverykey": RecoveryKeySheet(reason: .firstRun)
        case "recoverywaiting": RecoveryWaitingSheet()
        case "recoveryapprove": RecoveryApprovalSheet(request: RecoveryRequest(deviceId: "d", requestId: "r", fingerprint: "K7QF-29XM"))
        case "pinentry": PinEntrySheet(prompt: PinPrompt(purpose: .reset, attemptsLeft: 3))
        case "removed": DeviceStoppedView(state: .removed)
        case "superseded": DeviceStoppedView(state: .superseded)
        case "securityactivity": SecurityActivityView()
        case "reports": ReportsInboxView()
        case "applock": AppLockScreen(onUnlock: {})
        case "linkapprove": DeviceLinkApproveSheet()
        case "backup": KeyBackupSetupSheet {}
        case "chatpreview": ChatSurfacePreview()
        case "perfchat": PerfChatHarness()
        case "drawerchat": MainView()   // the chat preview inside the iPhone pager (MainView.DrawerChat)
        case "profile": ProfileView()
        case "feed": FeedView().environmentObject(ChatModel())
        case "music": MusicSearchSheet { _ in }
        case "story": StoryComposer { _, _ in }
        case "postcompose": PostComposer { _, _, _, _, _ in }
        default: MainView()
        }
    }
}

extension AppState {
    /// A mock workspace so authed screens render for screenshots (no network). DEBUG-only.
    func mockSession() {
        if current == nil {
            let w = Workspace(server: "https://demo.invalid", userId: "demo-user-01",
                              token: "demo", expiresAt: 0, name: "Demo")
            workspaces = [w]
            current = w
            deviceId = "demo-device-aa"
        }
    }
}
#endif
