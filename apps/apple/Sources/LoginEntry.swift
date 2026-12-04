import Foundation

/// What the log-in / create-account form accepts, before anything goes near the network
/// (Foundation only, so the logic tests compile it as is).
///
/// - **Log in** (an existing account, e.g. on a second device) needs only WHERE the skwod is:
///   an invite link with or without its code, a `skwod://join/` link, the bare 52-character host
///   key, an `https://` address, or a skwod this device already knows. A code in the link is
///   simply not used.
/// - **Create account** is the only mode that needs the invite's code.
enum LoginEntry {
    enum Mode: Equatable { case logIn, createAccount }

    /// The host key alphabet: z-base-32 (`core/skwod-net/src/invite.rs`, iroh `to_z32`).
    static let z32Alphabet = Set("ybndrfg8ejkmcpqxot1uwisza345h769")

    /// True for a bare host key: 52 characters of z-base-32, or the 64-character hex form iroh
    /// prints in logs.
    static func isBareNodeId(_ text: String) -> Bool {
        let t = text.lowercased()
        if t.count == 52 { return t.allSatisfy { z32Alphabet.contains($0) } }
        if t.count == 64 { return t.allSatisfy { $0.isHexDigit } }
        return false
    }

    /// The entry in a shape `InviteLink.parse` takes: a bare host key (optionally followed by
    /// `#code` or `.code`) becomes `skwod://join/<key>[#code]`; anything else is returned trimmed
    /// and otherwise unchanged (the parser decides whether it is valid).
    static func canonical(_ raw: String) -> String {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let head: Substring
        let code: Substring?
        if let i = text.firstIndex(where: { $0 == "#" || $0 == "." }) {
            head = text[..<i]; code = text[text.index(after: i)...]
        } else {
            head = Substring(text); code = nil
        }
        guard isBareNodeId(String(head)) else { return text }
        var out = "skwod://join/" + head.lowercased()
        if let code, !code.isEmpty { out += "#" + code }
        return out
    }

    /// The join code the form will SEND for `mode`, given the code the entry carried: none when
    /// logging in (an existing account never needs one), the normalised code when creating an
    /// account. nil for create-account means "ask for a code".
    static func codeToSend(_ carried: String?, mode: Mode) -> String? {
        guard mode == .createAccount, let carried else { return nil }
        let code = JoinCode.normalize(carried)
        return code.isEmpty ? nil : code
    }

    /// Which mode a link that ARRIVED (paste, scan, tap) should put the form in. A link with a
    /// code suggests a new member — unless the user had already chosen "Log in", which a paste
    /// must never undo (that is how a second device ended up on "Create account").
    static func modeAfterAdopting(hasCode: Bool, userChoseLogIn: Bool) -> Mode {
        if userChoseLogIn { return .logIn }
        return hasCode ? .createAccount : .logIn
    }
}

/// Join codes as people type them: `SKWD-AB12-CD34` (a host's setup / friend code) or eight
/// characters (`AB12CD34`, an invite made in the app). Typed in lower case, with spaces, with or
/// without dashes, pasted with a trailing newline — all the same code.
enum JoinCode {
    static func normalize(_ raw: String) -> String {
        // Keep what a code can contain; spaces, newlines, dots and the rest are dropped.
        let kept = raw.uppercased().unicodeScalars.filter {
            $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "-" || $0 == "_")
        }
        let s = String(String.UnicodeScalarView(kept))
        let bare = s.replacingOccurrences(of: "-", with: "")
        // Nothing but dashes / separators: no code at all.
        if bare.replacingOccurrences(of: "_", with: "").isEmpty { return "" }
        // The setup-code shape: SKWD + 8 → SKWD-XXXX-XXXX whatever dashes were typed.
        if bare.hasPrefix("SKWD"), bare.count == 12, !bare.contains("_") {
            let body = Array(bare.dropFirst(4))
            return "SKWD-" + String(body[0..<4]) + "-" + String(body[4..<8])
        }
        // An eight-character app invite: dashes typed for readability go.
        if bare.count == 8, !bare.contains("_") { return bare }
        return s
    }
}

/// Build 52: the owner's one-time setup link. `skwod init` (and the host's admin page) makes ONE
/// code of the shape `SKWD-XXXX-XXXX`; whoever signs up with it first becomes the owner, and then
/// it is spent. Invites for friends are made in the app and never have that shape (eight
/// characters, no prefix). A friend who is sent the owner link by mistake is told what it is,
/// not "that invite isn't recognised". Same rule and words as Android's `OwnerSetupLink`.
enum OwnerSetupLink {
    static let notAnInvite = "This is the owner's one-time setup link, not an invite. Ask the host for an invite link."
    static let alreadyClaimed = "This is the owner's one-time setup link, not an invite, and it has already been claimed. Ask the host for an invite link."
    static let ownerNote = "This is the owner's one-time setup link, not an invite: whoever signs up with it first becomes the owner of this Skwod. Don't send it to friends."

    /// Is `code` (as typed or carried by a link) the owner's setup code?
    static func isSetupCode(_ code: String?) -> Bool {
        guard let code else { return false }
        return JoinCode.normalize(code).hasPrefix("SKWD-")
    }

    /// What the host's "not valid" means for `code`. nil: not the owner link (the usual
    /// invite wording applies). `"claimed"` is the host's word for a spent setup code.
    static func problem(reason: String?, code: String?) -> String? {
        if reason == "claimed" { return alreadyClaimed }
        return isSetupCode(code) ? notAnInvite : nil
    }

    /// What to say under a VALID code: the owner link is labelled, never refused (the owner
    /// joins with it). nil: a friend invite.
    static func validNote(code: String?) -> String? {
        isSetupCode(code) ? ownerNote : nil
    }

    /// A sign-up the host refused (403) with a setup code: it was spent meanwhile, or never
    /// checked. nil: anything else keeps its usual sentence.
    static func signupRefused(code: String?, errorText: String) -> String? {
        let d = errorText.lowercased()
        guard isSetupCode(code), d.contains("403") || d.contains("forbidden") else { return nil }
        return notAnInvite
    }
}

/// One way in (build 53.1): paste or open a link, type a username and password, "Continue".
///
/// Each skwod is its own server with its own accounts: an account on one skwod does not exist on
/// another. What "Continue" sends first depends on where the link points (`firstRequest`):
/// - a skwod this device already knows: sign in. A refused sign-in (401: the host answers the same
///   for an unknown username and a wrong password, so nothing tells whether a username exists) on
///   an invite OFFERS a new account, created only after the person says so and types the password
///   again; without a code it explains that a new account needs an invite link.
/// - a NEW skwod, with an invite code: create the account (the password twice). A password is never
///   tried there as a sign-in unless the person taps "Sign in" (their username is taken there): a
///   link to someone's own host must not collect the password a person uses elsewhere.
/// - a NEW skwod, no code (a Skwod link): sign in, after a one-time "Sign in to …?" with the key.
/// And no password goes anywhere whose pinned key failed its check (`maySendPassword`).
/// Same rules and words as Android's `AccountFlow`.
enum AccountFlow {
    /// What "Continue" sends.
    enum Request: Equatable {
        case signIn
        case signUp
        /// Ask "Sign in to …?" first; nothing is sent until the person says yes.
        case confirmHost
    }

    /// - `knownHost`: a workspace of this device, or a skwod it signed into before (by key).
    /// - `hostConfirmed`: the person already said yes to "Sign in to …?" for this host.
    /// - `chosenSignIn`: the person tapped "Sign in" after "already taken" on a new skwod.
    static func firstRequest(knownHost: Bool, hasInviteCode: Bool, hostConfirmed: Bool, chosenSignIn: Bool) -> Request {
        if knownHost { return .signIn }
        if hasInviteCode { return chosenSignIn ? .signIn : .signUp }
        return hostConfirmed ? .signIn : .confirmHost
    }

    /// What the host's key check said, before any request that carries a password.
    enum PinCheck: Equatable {
        /// A p2p host: the connection only succeeds if the other end holds the key in the link.
        case keyProven
        /// A classic https host this device has no pin for (nothing to compare yet).
        case unpinned
        /// It claims to be a skwod this device is in, but failed the pinned-key proof.
        case mismatch
    }

    static func maySendPassword(_ pin: PinCheck) -> Bool { pin != .mismatch }

    /// On a new skwod's invite, when to offer the explicit "Sign in" (the only way a password is
    /// tried there as a sign-in): the username is taken there, or the invite can't make an account
    /// any more (spent, expired, refused — 403) — a member who reinstalled still gets back in.
    static func offersSignIn(afterSignUpError errorText: String?, inviteRefused: Bool) -> Bool {
        if inviteRefused { return true }
        guard let errorText else { return false }
        if isTaken(errorText) { return true }
        if let status = SessionRefusal.httpStatus(errorText) { return status == 403 }
        return errorText.lowercased().contains("forbidden")
    }

    /// Under a refused invite on a new skwod, beside "Sign in".
    static func inviteRefusedSignIn(_ known: String?) -> String {
        "Already have an account on \(name(known))? Sign in instead."
    }

    /// A sign-up refused because the username is taken there (409).
    static func isTaken(_ errorText: String) -> Bool {
        if let status = SessionRefusal.httpStatus(errorText) { return status == 409 }
        let d = errorText.lowercased()
        return d.contains("409") || d.contains("conflict")
    }

    /// What the form shows after "Continue".
    enum Outcome: Equatable {
        /// Signed in: the usual device step follows (link approval, pairing).
        case signedIn
        /// Bad credentials, and the link carries an invite code: offer Create account / Try again.
        case offerCreate
        /// Bad credentials, no invite code: explain that a new account needs an invite link.
        case needsInvite
        /// Anything else: the usual sentence for that error.
        case failed
    }

    static func afterSignIn(succeeded: Bool, errorText: String, hasInviteCode: Bool) -> Outcome {
        if succeeded { return .signedIn }
        guard isBadCredentials(errorText) else { return .failed }
        return hasInviteCode ? .offerCreate : .needsInvite
    }

    /// The core's error for a refused sign-in: the host answers 401 for a wrong password and for
    /// a username it doesn't have alike (`http status 401: …`). The status decides when there is one.
    static func isBadCredentials(_ errorText: String) -> Bool {
        if let status = SessionRefusal.httpStatus(errorText) { return status == 401 }
        return errorText.lowercased().contains("unauthorized")
    }

    /// Why a confirmed create can't go ahead yet. `.ok` is the ONLY answer that may call sign-up.
    enum CreateCheck: Equatable { case ok, notConfirmed, noInviteCode, badUsername, tooShort, mismatch }

    static func createCheck(confirmed: Bool, inviteCode: String?, username: String,
                            password: String, passwordAgain: String) -> CreateCheck {
        guard confirmed else { return .notConfirmed }
        guard let inviteCode, !inviteCode.isEmpty else { return .noInviteCode }
        let validName = (3...32).contains(username.count)
            && username.allSatisfy { ($0.isASCII && $0.isLowercase && $0.isLetter) || ($0.isASCII && $0.isNumber) || $0 == "_" }
        guard validName else { return .badUsername }
        guard password.count >= 8 else { return .tooShort }
        guard password == passwordAgain else { return .mismatch }
        return .ok
    }

    /// The skwod's name as these sentences use it: the name this device already knows for it (or
    /// a classic server's domain), else "this skwod". Never a name taken from the link, and never
    /// the placeholder "My Skwod" (it names nothing). The host tells its name to members only.
    static func name(_ known: String?) -> String {
        let n = (known ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if n.isEmpty || ["my skwod", "skwod"].contains(n.lowercased()) { return "this skwod" }
        return n
    }

    // MARK: words

    static let continueButton = "Continue"
    static let signInButton = "Sign in"
    static let cancelButton = "Cancel"

    /// Above the fields, on a new skwod opened from an invite.
    static func newHere(_ known: String?) -> String {
        "New to \(name(known))? Choose a username and a new password for it — don't reuse a password from another skwod."
    }

    static func taken(_ known: String?, username: String) -> String {
        "\(username) is already taken on \(name(known)). If that's your account here, sign in instead."
    }

    /// The one-time question before a password goes to a new skwod reached by a link without a code.
    static func confirmHost(_ known: String?) -> String {
        "Sign in to \(name(known))? Only continue if this link came from one of your own devices or someone you trust."
    }
    static let createButton = "Create account"
    static let tryAgainButton = "Try again"
    static let passwordAgain = "Password again"

    static func offerCreate(_ known: String?, username: String) -> String {
        "No account with that username and password on \(name(known)). Create a new account “\(username)” here? Accounts don't carry over between skwods."
    }

    static func needsInvite(_ known: String?) -> String {
        "Wrong username or password for \(name(known)). To create an account here you need an invite link from its owner or an admin."
    }

    /// Under the "Password again" field, for each check that is not `.ok`.
    static func problem(_ check: CreateCheck) -> String? {
        switch check {
        case .ok, .notConfirmed: return nil
        case .noInviteCode: return "Creating an account needs an invite link from the owner or an admin."
        case .badUsername: return "Usernames are 3–32 characters: a–z, 0–9, underscore."
        case .tooShort: return "Passwords need at least 8 characters. Go back and pick a longer one."
        case .mismatch: return "The passwords don't match."
        }
    }
}

/// Hosts the person said yes to in "Sign in to …?" (`AccountFlow.confirmHost`), by their stored
/// address (`skwod://join/<key>` names the key itself). Only addresses — nothing secret.
enum HostConfirmStore {
    private static let key = "confirmed-sign-in-hosts"

    static func contains(_ address: String, defaults: UserDefaults = .standard) -> Bool {
        (defaults.stringArray(forKey: key) ?? []).contains(address)
    }

    static func add(_ address: String, defaults: UserDefaults = .standard) {
        var list = defaults.stringArray(forKey: key) ?? []
        guard !list.contains(address) else { return }
        list.append(address)
        defaults.set(Array(list.suffix(50)), forKey: key)
    }

    /// The skwod at these addresses was erased, forgotten or signed out of: signing in to it
    /// again asks again.
    static func remove(_ addresses: [String], defaults: UserDefaults = .standard) {
        let list = defaults.stringArray(forKey: key) ?? []
        let kept = list.filter { !addresses.contains($0) }
        if kept.count != list.count { defaults.set(kept, forKey: key) }
    }

    /// Full reset.
    static func clearAll(defaults: UserDefaults = .standard) {
        defaults.removeObject(forKey: key)
    }

    /// The addresses a workspace may have been confirmed under: its stored address, and (p2p)
    /// `skwod://join/<node id>`.
    static func addresses(server: String, nodeId: String?) -> [String] {
        var out = [server]
        if let nodeId, !nodeId.isEmpty { out.append("skwod://join/\(nodeId)") }
        return out
    }
}
