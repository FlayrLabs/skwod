import SwiftUI

/// Connect to a skwod: paste or open a link, type a username and password, "Continue".
/// skwod hosts nothing — every skwod is run by a friend. The link is where it lives
/// (`skwod://join/<host key>`, or the `https://skwod.io/join#…` share form) and, in an invite,
/// how they let you in (`#<code>`). Classic `https://` servers (a VPS on a domain) keep working
/// with the same form.
///
/// One way in (`AccountFlow`): "Continue" always tries to sign in first. If the host says the
/// username and password don't match and the link is an invite, it OFFERS to create a new account
/// on this skwod (accounts don't carry over between skwods), and creates one only after the person
/// says so and types the password again. Without an invite code it explains that a new account
/// needs an invite link.
struct AuthView: View {
    @EnvironmentObject private var app: AppState
    /// Called after a successful connect (used when adding a workspace from a sheet).
    var onConnected: (() -> Void)? = nil
    /// "Log in again" for one signed-out skwod (from its rail tile): opens with its address filled in.
    var relogin: Workspace? = nil
    /// The link in the form: an invite, a Skwod link (no code), a host key or an address.
    @State private var link = ""
    /// What we're doing while the button spins ("Finding your host…").
    @State private var statusText = ""
    @State private var showScanner = false
    @State private var username = ""
    @State private var password = ""
    /// Create account only: the password typed once more.
    @State private var passwordAgain = ""
    @State private var busy = false
    @State private var errorText = ""
    /// The last attempt could not reach a p2p host: the button says "Try again" and tips show.
    @State private var hostUnreachable = false
    /// A device pairing by a scanned (or pasted) "Add a device" code (build 48).
    @State private var pairing: NewDevicePairing?
    @State private var showHost = false
    /// If the pasted address is a skwod you already belong to (it just moved), its name — for a
    /// credential-free Reconnect instead of making you sign in again.
    @State private var reconnectName: String?
    /// Addresses (no credentials) the user has signed into before — kept across sign-out for a
    /// one-tap sign in again. Loaded on appear.
    @State private var knownServers: [KnownServer] = []
    /// What the host said about the invite in the link field — asked the moment a link is
    /// scanned or pasted, BEFORE anyone picks a name and a password for it.
    @State private var inviteState: InviteState = .unknown
    /// Where the form is: the sign-in, the offer to create an account, or its confirmation.
    @State private var step: Step = .form
    /// On a new skwod's invite: the person tapped "Sign in" after "already taken" — the only way
    /// a password is tried there as a sign-in.
    @State private var chosenSignIn = false
    /// The last sign-up on a new skwod said the username is taken: offer "Sign in".
    @State private var takenName = false
    /// "Sign in to …?" is on screen (a new skwod reached by a link without a code).
    @State private var confirmingHost = false
    @FocusState private var focus: Field?

    private enum InviteState: Equatable {
        case unknown, checking
        case valid(requiresApproval: Bool)
        /// Expired, used up / revoked, or not a code this skwod knows. The sentence to show.
        case invalid(String)
        /// The host did not answer, so nothing is known yet (creating an account will ask again).
        case unreachable
    }

    private enum Step: Equatable {
        /// Link, username, password, "Continue" (signs in).
        case form
        /// The sign-in was refused and the link is an invite: Create account / Try again.
        case offerCreate
        /// "Create account" was chosen: the password once more, then sign-up with the invite code.
        case confirmCreate
    }

    private enum Field { case link, username, password, passwordAgain }

    var body: some View {
        ZStack {
            AuthBackground()
            ScrollView {
                GlassEffectContainer(spacing: 18) {
                    VStack(spacing: 22) {
                        header
                        controls
                    }
                    .frame(maxWidth: 400)
                    .padding(28)
                    .frame(maxWidth: .infinity)   // center the 400-wide form in the window
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 560, idealWidth: 620, minHeight: 720, idealHeight: 800)
        #endif
        .task(id: link) {
            // "You're already in X — it just moved": only probed for https addresses. A p2p host is
            // never dialed just because text was typed; that happens when the user submits.
            reconnectName = nil
            // Nor for an address that only ARRIVED (a tapped link): nothing is dialed for it
            // until the user submits, or changes the field themselves.
            guard InviteDialRule.mayProbe(entry: link, outsideEntry: outsideEntry) else { return }
            guard case .https(let a)? = (try? InviteLink.parse(link))?.address, a.count > 10 else { return }
            try? await Task.sleep(for: .milliseconds(600))
            reconnectName = await app.knownSkwodName(a)
        }
        .onAppear {
            knownServers = KnownServerStore.all()
            if let relogin {
                link = relogin.server
                focus = .username
            }
            adoptSignedOut()
            adoptIncomingInvite()
            #if DEBUG
            if let invite = E2E.env("SKWOD_E2E_INVITE"), link.isEmpty { adopt(invite) }
            if let qr = E2E.env("SKWOD_E2E_PAIR_QR"), pairing == nil, app.workspaces.isEmpty { adopt(qr) }
            #endif
        }
        .onChange(of: app.incomingInvite) { _, _ in adoptIncomingInvite() }
        .sheet(item: $pairing) { p in NewDevicePairingSheet(pairing: p).environmentObject(app) }
        .onChange(of: app.signedOut) { _, _ in adoptSignedOut() }
        .onChange(of: link) { _, _ in
            if !checkingLink { inviteState = .unknown }
            chosenSignIn = false; confirmingHost = false; takenName = false
            backToForm()
        }
        // An offer names the username it would create: a changed name or password goes back to
        // "Continue" (sign in first), so nothing is ever created that wasn't shown.
        .onChange(of: username) { _, _ in takenName = false; backToForm() }
        .onChange(of: password) { _, _ in backToForm() }
        #if os(iOS)
        .sheet(isPresented: $showScanner) {
            QRScannerSheet(prompt: "Point the camera at your host's invite, or at “Add a device” on your other device.") { scanned in
                showScanner = false
                // After the scanner has gone: a pairing QR opens a sheet of its own.
                Task { try? await Task.sleep(for: .milliseconds(600)); adopt(scanned) }
            }
        }
        #endif
    }

    private func backToForm() {
        guard step != .form else { return }
        step = .form; passwordAgain = ""; errorText = ""
    }

    /// True when this Mac runs its own skwod server, so the form can pin a "This Mac" chip.
    private var hostsThisMac: Bool {
        #if os(macOS)
        return HostManager.shared.hasHostedBefore
        #else
        return false
        #endif
    }

    /// The host's own stable localhost address ("" on platforms that can't host).
    private static var localHostURL: String {
        #if os(macOS)
        return HostManager.localURL
        #else
        return ""
        #endif
    }

    /// A one-tap server-address chip under the link field.
    private func serverChip(icon: String, name: String, accented: Bool = false, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: icon).font(.system(size: 11))
                Text(name).font(.system(size: 13, weight: .medium)).lineLimit(1)
            }
            .foregroundStyle(accented ? AnyShapeStyle(Color.skAccent) : AnyShapeStyle(.white.opacity(0.85)))
            .padding(.horizontal, 11).padding(.vertical, 6)
            .background(accented ? AnyShapeStyle(Color.skAccent.opacity(0.15)) : AnyShapeStyle(.white.opacity(0.08)), in: Capsule())
        }
        .buttonStyle(.plain)
    }

    /// The link parsed, if it is valid so far. A bare 52-character host key counts.
    private var parsedEntry: ParsedInvite? { try? InviteLink.parse(LoginEntry.canonical(link)) }

    /// The name this device already knows for the skwod in the field (a workspace, or one it has
    /// signed into before), else a classic server's domain. nil otherwise: the host tells its name
    /// to members only, and nothing is asked of it for this.
    private var entryName: String? {
        guard let address = parsedEntry?.address else { return nil }
        if let w = app.workspaces.first(where: { (address.nodeId != nil && $0.nodeId == address.nodeId) || $0.server == address.stored }) {
            return w.displayName
        }
        if let known = knownServers.first(where: { $0.address == address.stored }) { return known.name }
        if case .https(let url) = address { return URL(string: url)?.host }
        return nil
    }

    /// The link's host is a workspace of this device, or one it signed into before — by its key
    /// for a p2p skwod (the stored `skwod://join/<key>` names the key itself).
    /// A classic https skwod counts only with a pinned key, checked before the password goes
    /// (`pinCheck`); an address alone is not proof.
    private var knownHost: Bool {
        guard let address = parsedEntry?.address else { return false }
        if let nodeId = address.nodeId {
            return app.workspaces.contains { $0.nodeId == nodeId } || knownServers.contains { $0.address == address.stored }
        }
        return app.workspaces.contains { $0.nodeId == nil && $0.server == address.stored && $0.pinnedKey != nil }
    }

    /// What "Continue" sends first (`AccountFlow.firstRequest`).
    private var request: AccountFlow.Request {
        AccountFlow.firstRequest(knownHost: knownHost, hasInviteCode: inviteCode != nil,
                                 hostConfirmed: parsedEntry.map { HostConfirmStore.contains($0.address.stored) } ?? false,
                                 chosenSignIn: chosenSignIn)
    }

    /// A new skwod opened from an invite: "Continue" creates the account (the password twice).
    private var newSkwodSignUp: Bool { step == .form && request == .signUp }

    /// A short, comparable form of the host's key for "Sign in to …?" (a classic server: its domain).
    private var hostFingerprint: String? {
        guard let address = parsedEntry?.address else { return nil }
        if let nodeId = address.nodeId { return "Host key \(InviteLink.shortKey(nodeId))" }
        if case .https(let url) = address { return URL(string: url)?.host }
        return nil
    }

    /// "Continue": the first request this link allows.
    private func submit() async {
        if step == .confirmCreate { await createAccount(); return }
        switch request {
        case .signIn: await authenticate()
        case .signUp: await createAccount()
        case .confirmHost:
            #if DEBUG
            // Automation has no one to answer "Sign in to …?".
            if E2E.env("SKWOD_E2E_USER") != nil, let p = parsedEntry {
                HostConfirmStore.add(p.address.stored)
                await authenticate()
                return
            }
            #endif
            errorText = ""
            withAnimation(.smooth) { confirmingHost = true }
        }
    }

    /// Take a link that arrived from outside (deep link). Shown in the form; nothing is sent
    /// anywhere until the user fills in credentials and submits.
    private func adoptIncomingInvite() {
        guard let raw = app.incomingInvite else { return }
        // A tapped link is whatever its author wrote. Its host is NOT contacted to "check the
        // invite" on arrival — that would tell the author this device's IP address and that
        // Skwod is installed, for one tap. The check runs when the user submits the form.
        outsideEntry = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        adopt(raw, source: .outsideLink)
        // On the signed-out root screen the invite has been consumed; in the add-a-skwod sheet it
        // stays set (it is what keeps the sheet open) and is cleared when the sheet closes.
        if onConnected == nil { app.incomingInvite = nil }
    }

    /// The server ended this skwod's session: open with its address filled in.
    private func adoptSignedOut() {
        guard onConnected == nil, let notice = app.signedOut, link.isEmpty else { return }
        link = notice.address
        #if DEBUG
        // End-to-end automation: after a `signout` command, sign back in with the test account
        // (the same form, the same `authenticate()`), a little later so the signed-out screen
        // can be observed first. `SKWOD_E2E_RELOGIN=any` also signs back in when the session was
        // ended for the user (a superseded install after "Set up this device again").
        let relogin = E2E.env("SKWOD_E2E_RELOGIN")
        if (notice.byUser && relogin == "1") || relogin == "any",
           let u = E2E.env("SKWOD_E2E_USER"), let p = E2E.env("SKWOD_E2E_PASSWORD") {
            username = u; password = p
            Task {
                try? await Task.sleep(for: .seconds(Double(E2E.env("SKWOD_E2E_RELOGIN_DELAY") ?? "") ?? 8))
                guard app.signedOut != nil else { return }
                await authenticate()
                if !errorText.isEmpty {
                    try? errorText.write(to: E2E.outDir.appendingPathComponent("auth-error.txt"), atomically: true, encoding: .utf8)
                }
            }
        }
        #endif
    }

    /// True while `adopt` is putting a link into the field (so the change does not reset the
    /// check that is about to run for that very link).
    @State private var checkingLink = false

    /// The link a tap outside the app put into the form, while it is still what the field
    /// holds (`InviteDialRule`).
    @State private var outsideEntry: String?

    /// Ask the host whether this invite still lets someone in. Runs when the USER scans or
    /// pastes a link — not while typing, and not for a link that merely arrived from outside
    /// — and again before an account is created.
    /// Returns false only when the host said the invite is no good.
    @discardableResult
    private func checkInviteNow(_ invite: ParsedInvite) async -> Bool {
        guard let code = invite.joinCode else { return true }
        inviteState = .checking
        guard let base = try? await app.liveBase(for: invite.address),
              let check = try? await checkInvite(baseUrl: base, joinCode: code) else {
            inviteState = .unreachable
            return true
        }
        #if DEBUG
        E2E.noteInviteCheck(valid: check.valid, reason: check.reason, requiresApproval: check.requiresApproval)
        #endif
        if check.valid {
            inviteState = .valid(requiresApproval: check.requiresApproval)
            return true
        }
        inviteState = .invalid(Self.inviteProblem(check.reason, code: code))
        return false
    }

    static func inviteProblem(_ reason: String?, code: String?) -> String {
        // Build 52: the owner's one-time setup link is not an invite — said as that.
        if let owner = OwnerSetupLink.problem(reason: reason, code: code) { return owner }
        switch reason {
        case "expired": return "This invite has expired. Ask your host to send a new one."
        case "used": return "This invite has already been used or was cancelled. Ask your host to send a new one."
        default: return "This Skwod doesn't recognise that invite. Check that you have the whole link, or ask your host for a new one."
        }
    }

    /// Put a link (deep link, QR scan, pasteboard) into the field. Invalid input is shown as an
    /// error and never placed in the field.
    private func adopt(_ raw: String, source: InviteDialRule.Source = .userAction) {
        if PairingCopy.looksLikePairingCode(raw) {
            adoptPairing(raw)
            return
        }
        do {
            let parsed = try InviteLink.parse(LoginEntry.canonical(raw))
            errorText = ""
            checkingLink = true
            link = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            // Before the name and password are even asked for: is this invite still good?
            // (Asked only when the user brought the link in; see `adoptIncomingInvite`.)
            let precheck = Task { () -> Bool in
                guard parsed.joinCode != nil, InviteDialRule.mayDialBeforeSubmit(source) else {
                    inviteState = .unknown
                    checkingLink = false
                    return true
                }
                let ok = await checkInviteNow(parsed)
                checkingLink = false
                return ok
            }
            focus = .username
            #if DEBUG
            // End-to-end automation (E2EHooks.swift): fill in the test account and submit.
            if let u = E2E.env("SKWOD_E2E_USER"), let p = E2E.env("SKWOD_E2E_PASSWORD") {
                username = u; password = p; passwordAgain = p; focus = nil
                Task {
                    if !(await precheck.value), case .invalid(let why) = inviteState {
                        try? FileManager.default.createDirectory(at: E2E.outDir, withIntermediateDirectories: true)
                        try? why.write(to: E2E.outDir.appendingPathComponent("auth-error.txt"), atomically: true, encoding: .utf8)
                    }
                }
                Task {
                    try? await Task.sleep(for: .seconds(E2E.submitDelay))
                    // An invite the host already refused never reaches the form's submit.
                    if case .invalid = inviteState { return }
                    await submit()
                    // Automation has no one to press "Create account": a new test account is
                    // confirmed with the same password, the way a person would.
                    if step == .offerCreate {
                        step = .confirmCreate; passwordAgain = p
                        await createAccount()
                    }
                    if !errorText.isEmpty {
                        try? FileManager.default.createDirectory(at: E2E.outDir, withIntermediateDirectories: true)
                        try? errorText.write(to: E2E.outDir.appendingPathComponent("auth-error.txt"), atomically: true, encoding: .utf8)
                    }
                }
            }
            #else
            _ = precheck
            #endif
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func pasteFromClipboard() {
        if let text = Clipboard.string() { adopt(text) }
    }

    /// "Paste a code from your other device": the text under the QR of "Add a device", for a
    /// device with no camera. It takes exactly the path a scanned QR takes (`adoptPairing`).
    private func pastePairingCode() {
        guard let text = Clipboard.string(), PairingCopy.looksLikePairingCode(text) else {
            errorText = PairingCopy.notAPairingCode
            return
        }
        adoptPairing(text)
    }

    private var header: some View {
        VStack(spacing: 12) {
            SkwodLogoTile(size: 96)
            Text("Skwod").font(.system(size: 36, weight: .bold, design: .rounded)).foregroundStyle(.white)
            Text("end-to-end encrypted").font(.skSubhead).foregroundStyle(.white.opacity(0.55))
        }
        .padding(.bottom, 6)
    }

    private var controls: some View {
        VStack(spacing: 16) {
            if let notice = app.signedOut, onConnected == nil {
                VStack(alignment: .leading, spacing: 8) {
                    Label(notice.byUser ? "You signed out of \(notice.name)" : "You've been signed out of \(notice.name)",
                          systemImage: notice.byUser ? "person.crop.circle.badge.checkmark" : "person.crop.circle.badge.exclamationmark")
                        .font(.skSubhead.weight(.semibold)).foregroundStyle(.white)
                    Text(notice.byUser
                         ? "Your messages and keys are still on this device, locked. Sign in again to carry on where you left off — this device doesn't need to be added again."
                         : "Your session there ended — it expired, or it was closed from another device. Sign in again to carry on; your messages and keys on this device are still here.")
                        .font(.skCaption).foregroundStyle(.white.opacity(0.7)).fixedSize(horizontal: false, vertical: true)
                    ForEach(app.workspaces.filter { !$0.isSignedOut && $0.id != notice.workspaceId }) { other in
                        Button("Open \(other.displayName) instead") { Task { await app.activate(other) } }
                            .font(.skCaption.weight(.semibold)).buttonStyle(.plain).foregroundStyle(.skAccent)
                    }
                }
                .padding(14).frame(maxWidth: .infinity, alignment: .leading)
                .glassEffect(.regular, in: .rect(cornerRadius: 16, style: .continuous))
                .accessibilityIdentifier("auth.signedOut")
            }
            // Build 48: signing in on a new device is one scan of the QR your other device shows
            // (Profile → Devices → Add a device) — or, with no camera, a paste of the same code.
            // The link field below stays as the fallback.
            VStack(spacing: 6) {
                #if os(iOS)
                Button { showScanner = true } label: {
                    Label("Scan from your other device", systemImage: "qrcode.viewfinder")
                        .fontWeight(.semibold).frame(maxWidth: .infinity).padding(.vertical, 6)
                }
                .controlSize(.large).buttonStyle(.glassProminent).tint(.skAccent).foregroundStyle(.black)
                .accessibilityIdentifier("auth.scanPairing")
                #endif
                Button { pastePairingCode() } label: {
                    Label(PairingCopy.pasteCodeButton, systemImage: "doc.on.clipboard")
                }
                .font(.skCaption.weight(.semibold)).buttonStyle(.plain).foregroundStyle(.skAccent)
                .accessibilityIdentifier("auth.pastePairing")
                Text("Have a link instead? Paste it below.")
                    .font(.skMicro).foregroundStyle(.white.opacity(0.45))
            }

            // One field for every link: an invite, the Skwod link from a device you already use,
            // a skwod:// link, a host key or an https:// address. The text is never cut at "#":
            // in the share link the host key itself is after the "#".
            glassField(icon: "link", placeholder: "Invite link or Skwod link", text: $link, field: .link)
            entryTools
            inviteStatus
            // One-tap "sign back into a skwod you've used" — addresses only, kept across sign-out.
            // When this Mac hosts a skwod, a pinned "This Mac" chip comes first so the host never
            // faces a blank address field, even with an empty history.
            if hostsThisMac || !knownServers.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        if hostsThisMac {
                            serverChip(icon: "desktopcomputer", name: "This Mac", accented: true) {
                                link = Self.localHostURL
                                focus = .username
                            }
                        }
                        ForEach(knownServers.filter { !hostsThisMac || $0.address != Self.localHostURL }) { known in
                            serverChip(icon: "clock.arrow.circlepath", name: known.name) {
                                link = known.address
                                focus = .username
                            }
                        }
                    }
                    .padding(.horizontal, 2)
                }
            }
            if newSkwodSignUp {
                // A new skwod: the account is made here, so the password must be new too.
                Text(AccountFlow.newHere(entryName))
                    .font(.skCaption).foregroundStyle(.white.opacity(0.7))
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 8)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("auth.newHere")
            }
            glassField(icon: "at", placeholder: "Username", text: $username, field: .username)
                .onChange(of: username) { _, v in
                    // Usernames are lowercase on the server — normalize as they type.
                    let lowered = v.lowercased()
                    if lowered != v { username = lowered }
                }
            if let hint = usernameHint {
                fieldHint(hint)
            }
            glassField(icon: "lock.fill", placeholder: "Password", text: $password, field: .password, secure: true)
            if step == .confirmCreate || newSkwodSignUp {
                glassField(icon: "lock.fill", placeholder: AccountFlow.passwordAgain, text: $passwordAgain, field: .passwordAgain, secure: true)
                    .accessibilityIdentifier("auth.passwordAgain")
                if let hint = createHint {
                    fieldHint(hint)
                }
            }

            if let name = reconnectName {
                VStack(alignment: .leading, spacing: 8) {
                    Text("You're already in “\(name)” — it just moved.")
                        .font(.skSubhead).foregroundStyle(.white)
                    Button(action: { Task { await reconnect(name) } }) {
                        HStack(spacing: 8) {
                            if busy { ProgressView().controlSize(.small) }
                            Image(systemName: "link"); Text("Reconnect to \(name)").fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity).padding(.vertical, 6)
                    }
                    .controlSize(.large).buttonStyle(.glassProminent).tint(.skAccent).foregroundStyle(.black)
                    .disabled(busy)
                }
                .padding(14)
                .glassEffect(.regular, in: .rect(cornerRadius: 16, style: .continuous))
            }

            if !errorText.isEmpty {
                Label(errorText, systemImage: "exclamationmark.triangle.fill")
                    .font(.skCaption).foregroundStyle(.red.opacity(0.9))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                if hostUnreachable {
                    Text(HostUnreachableHint.tips)
                        .font(.skMicro).foregroundStyle(.white.opacity(0.6))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                    // The relay setting lives in Profile, which a signed-out device can't open.
                    if !P2PManager.publicFallback {
                        Text(HostUnreachableHint.relaysOff)
                            .font(.skMicro).foregroundStyle(.orange.opacity(0.9))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .fixedSize(horizontal: false, vertical: true)
                        Button("Use a relay when needed, and try again") {
                            P2PManager.publicFallback = true
                            NotificationState.publicFallback = true
                            Task {
                                _ = await P2PManager.shared.applyRelaySetting()
                                await submit()
                            }
                        }
                        .font(.skCaption.weight(.semibold)).buttonStyle(.glass).tint(.skAccent)
                        .accessibilityIdentifier("auth.enableRelays")
                    }
                }
            }

            if takenName || (newSkwodSignUp && inviteRefused) {
                // The only way a password is tried as a sign-in on a new skwod's invite.
                if errorText != AccountFlow.taken(entryName, username: username) {
                    Text(AccountFlow.inviteRefusedSignIn(entryName))
                        .font(.skCaption).foregroundStyle(.white.opacity(0.7))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                Button(AccountFlow.signInButton) {
                    takenName = false; chosenSignIn = true
                    Task { await authenticate() }
                }
                .font(.skCaption.weight(.semibold)).buttonStyle(.glass).tint(.skAccent)
                .disabled(busy)
                .accessibilityIdentifier("auth.takenSignIn")
            }

            if confirmingHost {
                // A new skwod reached by a link without a code: say where the password is going.
                VStack(alignment: .leading, spacing: 10) {
                    Text(AccountFlow.confirmHost(entryName))
                        .font(.skSubhead).foregroundStyle(.white)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("auth.confirmHost")
                    if let fp = hostFingerprint {
                        Label(fp, systemImage: "key.fill")
                            .font(.skMicro.monospaced()).foregroundStyle(.white.opacity(0.6))
                    }
                    HStack(spacing: 10) {
                        Button {
                            if let p = parsedEntry { HostConfirmStore.add(p.address.stored) }
                            withAnimation(.smooth) { confirmingHost = false }
                            Task { await authenticate() }
                        } label: {
                            Text(AccountFlow.signInButton).fontWeight(.semibold).frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glassProminent).tint(.skAccent).foregroundStyle(.black)
                        .accessibilityIdentifier("auth.confirmHost.signIn")
                        Button {
                            withAnimation(.smooth) { confirmingHost = false }
                        } label: {
                            Text(AccountFlow.cancelButton).frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glass).tint(.skAccent)
                    }
                    .controlSize(.large)
                }
                .padding(14).frame(maxWidth: .infinity, alignment: .leading)
                .glassEffect(.regular, in: .rect(cornerRadius: 16, style: .continuous))
            } else if step == .offerCreate {
                // The host refused the sign-in and the link is an invite: maybe this person has
                // no account HERE yet. Nothing is created until they say so.
                VStack(alignment: .leading, spacing: 10) {
                    Text(AccountFlow.offerCreate(entryName, username: username))
                        .font(.skSubhead).foregroundStyle(.white)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("auth.offerCreate")
                    HStack(spacing: 10) {
                        Button {
                            withAnimation(.smooth) { step = .confirmCreate }
                            passwordAgain = ""; errorText = ""
                            focus = .passwordAgain
                        } label: {
                            Text(AccountFlow.createButton).fontWeight(.semibold).frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glassProminent).tint(.skAccent).foregroundStyle(.black)
                        .accessibilityIdentifier("auth.offerCreate.create")
                        Button {
                            withAnimation(.smooth) { step = .form }
                            password = ""; focus = .password
                        } label: {
                            Text(AccountFlow.tryAgainButton).frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.glass).tint(.skAccent)
                        .accessibilityIdentifier("auth.offerCreate.tryAgain")
                    }
                    .controlSize(.large)
                }
                .padding(14).frame(maxWidth: .infinity, alignment: .leading)
                .glassEffect(.regular, in: .rect(cornerRadius: 16, style: .continuous))
            } else {
                Button(action: { Task { await submit() } }) {
                    HStack(spacing: 8) {
                        if busy { ProgressView().controlSize(.small).tint(.white) }
                        Text(busy && !statusText.isEmpty ? statusText
                             : hostUnreachable ? "Try again"
                             : (step == .confirmCreate ? AccountFlow.createButton : AccountFlow.continueButton)).fontWeight(.semibold)
                    }
                    .frame(maxWidth: .infinity).padding(.vertical, 6)
                }
                .controlSize(.large).buttonStyle(.glassProminent).tint(.skAccent).foregroundStyle(.black)
                .disabled(busy || !(step == .confirmCreate || newSkwodSignUp ? createValid : formValid))
                .accessibilityIdentifier("auth.submit")
                if step == .confirmCreate {
                    Button(AccountFlow.tryAgainButton) {
                        withAnimation(.smooth) { step = .form }
                        passwordAgain = ""; errorText = ""; focus = .password
                    }
                    .font(.skCaption.weight(.semibold)).buttonStyle(.plain).foregroundStyle(.skAccent)
                    .disabled(busy)
                }
            }

            Text(footerText)
                .font(.skMicro).foregroundStyle(.white.opacity(0.4)).multilineTextAlignment(.center)

            #if os(macOS)
            Divider().overlay(.white.opacity(0.12)).padding(.vertical, 4)
            VStack(spacing: 6) {
                Text("Want to host your own Skwod?").font(.skCaption).foregroundStyle(.white.opacity(0.5))
                Button { showHost = true } label: {
                    Label("Start a server", systemImage: "server.rack").frame(maxWidth: .infinity).padding(.vertical, 2)
                }
                .controlSize(.large).buttonStyle(.glass).tint(.skAccent)
            }
            #endif
        }
        #if os(macOS)
        .sheet(isPresented: $showHost) {
            NavigationStack {
                // The wizard starts the server AND signs this Mac in as its owner over the local
                // path, so when it's done there is nothing left to fill in here.
                HostWizardView(onSignedIn: {
                    showHost = false
                    onConnected?()
                })
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Done") { showHost = false }
                    }
                }
            }
            .frame(minWidth: 640, minHeight: 680)
        }
        #endif
    }

    /// nil = fine so far; shown live under the field.
    private var usernameHint: String? {
        guard !username.isEmpty else { return nil }
        let valid = (3...32).contains(username.count)
            && username.allSatisfy { ($0.isASCII && $0.isLowercase && $0.isLetter) || ($0.isASCII && $0.isNumber) || $0 == "_" }
        return valid ? nil : "Usernames are 3–32 characters: a–z, 0–9, underscore."
    }

    /// The invite's code, normalised — only ever sent to CREATE an account.
    private var inviteCode: String? { LoginEntry.codeToSend(parsedEntry?.joinCode, mode: .createAccount) }

    private var createCheck: AccountFlow.CreateCheck {
        AccountFlow.createCheck(confirmed: step == .confirmCreate || newSkwodSignUp, inviteCode: inviteCode,
                                username: username, password: password, passwordAgain: passwordAgain)
    }

    /// Under "Password again": a short password at once, the rest once something is typed.
    private var createHint: String? {
        let check = createCheck
        if passwordAgain.isEmpty && check != .tooShort && check != .noInviteCode { return nil }
        return AccountFlow.problem(check)
    }

    /// Under the link field: paste / scan shortcuts, and — once the link parses as a p2p link —
    /// the skwod's name if this device knows it and the host's key in short form, so "is this
    /// really my friend's skwod?" has something to compare.
    @ViewBuilder private var entryTools: some View {
        HStack(spacing: 10) {
            Button { pasteFromClipboard() } label: { Label("Paste", systemImage: "doc.on.clipboard") }
            #if os(iOS)
            Button { showScanner = true } label: { Label("Scan QR", systemImage: "qrcode.viewfinder") }
            #else
            Button { if let text = QRCode.readFromImageFile() { adopt(text) } } label: {
                Label("QR from image…", systemImage: "qrcode.viewfinder")
            }
            #endif
            Spacer()
        }
        .font(.skCaption).buttonStyle(.plain).foregroundStyle(.skAccent)
        .padding(.horizontal, 8)
        if let nodeId = parsedEntry?.address.nodeId {
            Label((entryName.map { "\($0) · " } ?? "") + "Host key \(InviteLink.shortKey(nodeId))", systemImage: "key.fill")
                .font(.skMicro.monospaced()).foregroundStyle(.white.opacity(0.5))
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 8)
                .accessibilityIdentifier("auth.skwodName")
        }
    }

    /// Under the link field: what the host said about this invite.
    @ViewBuilder private var inviteStatus: some View {
        switch inviteState {
        case .unknown:
            EmptyView()
        case .checking:
            HStack(spacing: 6) {
                ProgressView().controlSize(.mini)
                Text("Checking this invite with the host…").font(.skMicro).foregroundStyle(.white.opacity(0.6))
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 8)
        case .valid(let requiresApproval):
            Label(OwnerSetupLink.validNote(code: parsedEntry?.joinCode)
                  ?? (requiresApproval ? "Invite is valid. If you're new here, the host will need to let you in after you sign up."
                                       : "Invite is valid."), systemImage: "checkmark.circle.fill")
                .font(.skMicro).foregroundStyle(.green.opacity(0.9))
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 8)
                .fixedSize(horizontal: false, vertical: true)
        case .invalid(let why):
            Label(why, systemImage: "xmark.octagon.fill")
                .font(.skCaption).foregroundStyle(.red.opacity(0.95))
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 8)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("auth.inviteInvalid")
        case .unreachable:
            Label("Couldn't reach the host to check this invite yet. You can still try — their computer may be asleep.", systemImage: "wifi.exclamationmark")
                .font(.skMicro).foregroundStyle(.orange.opacity(0.9))
                .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 8)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// The host already said this invite is no good: an account can't be created with it (a
    /// member can still sign in).
    private var inviteRefused: Bool {
        if case .invalid = inviteState { return true }
        return false
    }

    private var formValid: Bool {
        usernameHint == nil && !username.isEmpty && !password.isEmpty && parsedEntry != nil
    }

    private var createValid: Bool { createCheck == .ok && !inviteRefused }

    private func fieldHint(_ text: String) -> some View {
        Text(text).font(.skMicro).foregroundStyle(.orange.opacity(0.9))
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 8)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var footerText: String {
        "New here? Open your host's invite. Signing in on another device? Use the Skwod link from one you already use (server menu → Copy Skwod link) — no invite needed."
    }

    private func glassField(icon: String, placeholder: String, text: Binding<String>, field: Field, secure: Bool = false) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon).foregroundStyle(.skAccent.opacity(0.8)).frame(width: 20)
            Group {
                if secure { SecureField(placeholder, text: text) } else { TextField(placeholder, text: text) }
            }
            .textFieldStyle(.plain).foregroundStyle(.white)
            #if os(iOS)
            .textInputAutocapitalization(.never).autocorrectionDisabled()
            .keyboardType(field == .link ? .URL : .default)
            #endif
            .focused($focus, equals: field)
        }
        .padding(.horizontal, 16).padding(.vertical, 14)
        .glassEffect(.regular, in: .capsule)
        .contentShape(Capsule())
        // One tap on the capsule's padding focuses the field. A plain `.onTapGesture` here also
        // sat over the text field itself, where it could take the click meant for the field.
        .simultaneousGesture(TapGesture().onEnded { if focus != field { focus = field } })
    }

    /// A scanned (or pasted) "Add a device" code (build 48): it names a skwod (by key), a relay
    /// and an account, and carries a one-time code and a commitment. Nothing here touches the
    /// network: the next screen first asks "Join … as …?", and only then dials and pairs
    /// (`NewDevicePairing`).
    ///
    /// Security: anyone can print a QR, so a scanned one is never a reason to type a password, and
    /// pairing needs none. The skwod is named by a workspace this device already has, otherwise by
    /// the host's short key — never by anything the QR says — and the person picks the matching
    /// emoji on the device they already use.
    private func adoptPairing(_ raw: String) {
        do {
            let offer = try pairingQrDecode(text: raw.trimmingCharacters(in: .whitespacesAndNewlines),
                                            now: UInt64(Date().timeIntervalSince1970))
            let mine = app.workspaces.first { $0.nodeId == offer.nodeId }
            errorText = ""
            pairing = NewDevicePairing(offer: offer, known: mine != nil, knownName: mine?.name)
        } catch {
            errorText = coreErrorText(error, fallback: "That QR code isn't from Skwod's “Add a device”.")
            #if DEBUG
            E2E.pairingErrorDetail = String(describing: error)
            E2E.notePairing(.failed(errorText))
            #endif
        }
    }

    /// Credential-free reconnect to a skwod you already belong to whose address moved.
    private func reconnect(_ name: String) async {
        busy = true; errorText = ""; focus = nil
        var ok = false
        if let address = parsedEntry?.address, let base = try? await app.liveBase(for: address) {
            ok = await app.reconnectIfKnown(address, liveBase: base)
        }
        busy = false
        if ok { onConnected?() } else { errorText = "Couldn't verify that address is really “\(name).”" }
    }

    /// Validate the link and reach the skwod. Nothing touches the network before the link
    /// passes. nil: the reason is in `errorText`.
    private func reach() async -> (invite: ParsedInvite, base: String)? {
        let invite: ParsedInvite
        do { invite = try InviteLink.parse(LoginEntry.canonical(link)) } catch {
            errorText = error.localizedDescription
            return nil
        }
        // For a p2p host this finds the host by its key and connects — the connection only
        // succeeds if the other end holds that key.
        if let nodeId = invite.address.nodeId {
            statusText = "Finding your host…"
            RelayHintStore.set(invite.relayHint, for: nodeId)
        }
        // Bounded: the core gives up after ~20 s and P2PManager has its own backstop, so this
        // always ends in either a connection or the error below — never an endless spinner.
        do {
            let base = try await app.liveBase(for: invite.address)
            statusText = ""
            return (invite, base)
        } catch {
            hostUnreachable = invite.address.nodeId != nil
            errorText = invite.address.nodeId != nil
                ? HostUnreachableHint.message
                : "Can't reach that Skwod. Check the address."
            return nil
        }
    }

    /// The host's key check, before anything that carries a password. A p2p host proved its key by
    /// answering at all; a host that claims to be a skwod this device is in (instance id) but
    /// fails the pinned-key proof is an impostor echoing public values.
    private func pinCheck(_ invite: ParsedInvite, base: String) async -> AccountFlow.PinCheck {
        if await app.impersonatesKnownSkwod(base) { return .mismatch }
        if invite.address.nodeId != nil { return .keyProven }
        switch await app.provesPinnedKey(for: invite.address, base: base) {
        case .some(true): return .keyProven
        case .some(false): return .mismatch
        case .none: return .unpinned
        }
    }

    /// Sign in. Never creates an account (`AccountFlow`).
    private func authenticate() async {
        // A new skwod reached without a code: never before "Sign in to …?" was answered.
        if request == .confirmHost { withAnimation(.smooth) { confirmingHost = true }; return }
        busy = true; errorText = ""; statusText = ""; hostUnreachable = false; focus = nil
        step = .form
        defer { busy = false; statusText = "" }
        guard let reached = await reach() else { return }
        let (invite, base) = reached
        // If this is a skwod you're already in (it moved, or you now have its skwod:// address),
        // reconnect silently — no re-login.
        if await app.reconnectIfKnown(invite.address, liveBase: base) { onConnected?(); return }
        // If the address CLAIMS to be a skwod you're in (instanceId match) but failed the pinned-key
        // proof, it is an impostor echoing public identity values — refuse rather than fall through
        // to sending username+password there (credential-phishing defense).
        guard AccountFlow.maySendPassword(await pinCheck(invite, base: base)) else {
            errorText = "That address claims to be a Skwod you're in but failed its security check — don't enter your password."
            return
        }
        do {
            // Signing in never sends the invite's code: only a new account uses one up.
            let s = try await login(baseUrl: base, username: username, password: password)
            await app.signIn(s, address: invite.address, liveBase: base)
            onConnected?()
        } catch {
            switch AccountFlow.afterSignIn(succeeded: false, errorText: String(describing: error),
                                           hasInviteCode: invite.joinCode != nil) {
            case .offerCreate where chosenSignIn && !knownHost:
                // "Sign in" after "already taken": it was a sign-in, nothing more is offered.
                errorText = "Wrong username or password."
            case .offerCreate:
                withAnimation(.smooth) { step = .offerCreate }
            case .needsInvite:
                errorText = AccountFlow.needsInvite(entryName)
            case .signedIn, .failed:
                errorText = AuthView.message(for: error, signup: false)
            }
        }
    }

    /// "Create account", after the offer and with the password typed twice: sign up with the
    /// invite's code (which uses one of its uses), then join.
    private func createAccount() async {
        // The ONLY gate in front of sign-up: confirmed, with a code, the same password twice.
        let check = createCheck
        guard check == .ok, let joinCode = inviteCode else {
            errorText = AccountFlow.problem(check) ?? ""
            return
        }
        busy = true; errorText = ""; statusText = ""; hostUnreachable = false; focus = nil
        defer { busy = false; statusText = "" }
        guard let reached = await reach() else { return }
        let (invite, base) = reached
        // Ask now, before an account is created for nothing.
        if let check = try? await checkInvite(baseUrl: base, joinCode: joinCode) {
            #if DEBUG
            E2E.noteInviteCheck(valid: check.valid, reason: check.reason, requiresApproval: check.requiresApproval)
            #endif
            if !check.valid {
                inviteState = .invalid(Self.inviteProblem(check.reason, code: joinCode))
                return
            }
            inviteState = .valid(requiresApproval: check.requiresApproval)
        }
        guard AccountFlow.maySendPassword(await pinCheck(invite, base: base)) else {
            errorText = "That address claims to be a Skwod you're in but failed its security check — don't enter your password."
            return
        }
        let wasNewSkwod = request == .signUp
        do {
            let s = try await signup(baseUrl: base, username: username, password: password, joinCode: joinCode)
            // Sign-up only creates the account — the shell joins the server with the same code
            // (membership + auto-provisioned keys + channel discovery) once the workspace is live.
            app.pendingJoinCode = joinCode
            // …and remember it on disk until the join is finished: if the app is closed before
            // then, the next launch carries on instead of leaving an account that is in no server.
            PendingJoinStore.set(PendingJoin(code: joinCode), address: invite.address.stored)
            await app.signIn(s, address: invite.address, liveBase: base)
            // When the shell is already up (adding a second skwod), nothing re-runs its setup —
            // nudge it to run the join now.
            app.pendingJoinTick += 1
            onConnected?()
        } catch {
            let text = String(describing: error)
            if wasNewSkwod, AccountFlow.isTaken(text) {
                errorText = AccountFlow.taken(entryName, username: username)
                takenName = true
                return
            }
            // A spent or refused invite on a new skwod: a member who reinstalled signs in instead.
            if wasNewSkwod, AccountFlow.offersSignIn(afterSignUpError: text, inviteRefused: false) { takenName = true }
            errorText = OwnerSetupLink.signupRefused(code: joinCode, errorText: String(describing: error))
                ?? AuthView.message(for: error, signup: true)
        }
    }

    /// A human sentence for a failed signup/login. Works off the error's shape only.
    static func message(for error: Error, signup: Bool) -> String {
        if case CoreError.UpdateRequired = error {
            return "This Skwod needs a newer version of the app (or the host needs to update their server)."
        }
        let d = String(describing: error).lowercased()
        return d.contains("409") || d.contains("conflict") ? "That username is taken."
            : d.contains("password too short") || d.contains("400") || d.contains("bad request") ? "Check the username (a–z, 0–9, _) and password (at least 8 characters)."
            : d.contains("429") || d.contains("rate") ? "Too many attempts — wait a minute and try again."
            : d.contains("invite full") ? "This invite already has a lot of people waiting to be let in. Ask your host to approve them (or send you a new invite), then try again."
            : d.contains("403") || d.contains("forbidden") ? (signup ? "That invite isn't valid any more. Ask your host for a fresh one." : "This account can't sign in here.")
            : d.contains("401") || d.contains("unauthorized") ? "Wrong username or password."
            : d.contains("dns") || d.contains("connect") || d.contains("timed out") || d.contains("network") || d.contains("reach") ? "Can't reach that Skwod right now."
            : "Something went wrong. Try again."
    }
}
