import Foundation
import Combine

/// Composer: the preview for the first https link in the draft, made on the sender's device.
///
/// Automatic (owner's call, 0.55: no "Add preview" tap) when all of these hold:
/// - "Link previews" is on and a message is being composed (never for an edit);
/// - the person typed or pasted it in this session (`draftChanged`). A draft the app loaded
///   (`draftLoaded`: kept from before, given back after a failed send) is never fetched for until
///   the person edits it (security review);
/// - the link is safe to ask for without a tap (`autoFetchAllowed`): it has no query string, or a
///   big site's provider rebuilds the requests from the post's id (`LinkPreviewProviders`) so the
///   link's query is never sent. A query can carry a one-time token (sign-in links, password
///   resets, private shares) that an automatic request would use up or leak;
/// - the link looks finished: something follows it in the draft, or it arrived in one paste;
/// - then `debounce` passes with no further edit (each edit restarts the wait).
///
/// Any other link with a query gets the "Add preview" chip (`offeredURL`); a tap fetches it.
/// The card shows above the field with its ×; a removed card's link, or one whose fetch was
/// tried, is not fetched again for this draft; a failed fetch shows nothing. What the site
/// learns is stated under the setting (`LinkPreviewSetting.explanation`). Sending never waits:
/// a card already there goes with the message; one still loading (or not yet started) follows it
/// and is put on the sent message by an edit (`pendingAtSend`, `LatePreviewSender`).
@MainActor final class ComposerLinkPreview: ObservableObject {
    /// The card that goes with the next send (fetched, not removed).
    @Published private(set) var preview: LinkPreview?
    /// Being fetched right now.
    @Published private(set) var loadingURL: String?
    /// A link with a query that is fetched only on a tap: the "Add preview" chip offers it.
    @Published private(set) var offeredURL: String?
    /// The link an automatic fetch is waiting (debounce) or running for; nil: none.
    private(set) var scheduledURL: String?

    /// How long the draft has to stay unedited before the link is fetched.
    nonisolated static let defaultDebounce: Duration = .milliseconds(700)
    /// An edit that adds at least this many characters, the link among them, is a paste.
    static let pasteMinimum = 8

    typealias Fetch = @Sendable (String) async -> LinkPreview?
    private let fetch: Fetch
    private let defaults: UserDefaults
    private let debounce: Duration
    private var dismissed: Set<String> = []
    private var task: Task<Void, Never>?
    private var forURL: String?
    /// The link (== `forURL`) whose fetch already started in this draft: not again.
    private var attemptedURL: String?
    private var lastDraft = ""
    /// The link the person typed or pasted in this draft (never one the app loaded): the only one
    /// a send may still fetch for (`pendingAtSend`).
    private var typedURL: String?
    /// The fetch running for `forURL`, kept apart from `task` so a send can take it over
    /// (`pendingAtSend`) and it goes on after the composer is reset.
    private var inflight: (link: String, task: Task<LinkPreview?, Never>)?

    init(fetch: @escaping Fetch = { await LinkPreviewFetcher.preview(for: $0) }, defaults: UserDefaults = .standard,
         debounce: Duration = ComposerLinkPreview.defaultDebounce) {
        self.fetch = fetch
        self.defaults = defaults
        self.debounce = debounce
    }

    // MARK: rules (pure)

    /// May this link be fetched without a tap? No query string (the fragment is never sent), or
    /// a provider link, whose requests are rebuilt from the post's id without the query.
    nonisolated static func autoFetchAllowed(_ link: String) -> Bool {
        let beforeFragment = link.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        if !beforeFragment.contains("?") { return true }
        guard let url = URL(string: link) else { return false }
        return LinkPreviewProviders.match(url) != nil
    }

    /// Does the link look finished: is anything typed after it?
    nonisolated static func linkFinished(_ link: String, in draft: String) -> Bool {
        guard let r = draft.range(of: link) else { return false }
        return r.upperBound < draft.endIndex
    }

    // MARK: draft

    /// The person edited the draft (typed, pasted, picked an emoji in the field). `composing` is
    /// false while an old message is being edited: an edit carries no preview.
    func draftChanged(_ draft: String, composing: Bool = true) {
        observe(draft, composing: composing, byUser: true)
    }

    /// The draft was set by the app, not typed (a kept draft, text given back after a failed
    /// send, the edit banner opening or closing): nothing is fetched automatically for it. A card
    /// for a link no longer there goes.
    func draftLoaded(_ draft: String, composing: Bool = true) {
        observe(draft, composing: composing, byUser: false)
    }

    private func observe(_ draft: String, composing: Bool, byUser: Bool) {
        let previous = lastDraft
        lastDraft = draft
        let link = composing && LinkPreviewSetting.isOn(defaults) ? LinkPreviewWire.firstLink(in: draft) : nil
        if link != forURL {
            forURL = link
            attemptedURL = nil; typedURL = nil
            task?.cancel(); task = nil
            inflight?.task.cancel(); inflight = nil
            preview = nil; loadingURL = nil; scheduledURL = nil; offeredURL = nil
        }
        if byUser, let link { typedURL = link }
        guard let link, !dismissed.contains(link), preview == nil, loadingURL == nil, attemptedURL != link else { return }
        guard Self.autoFetchAllowed(link) else {
            offeredURL = link      // only on a tap
            return
        }
        guard byUser else { return }
        let pasted = !previous.contains(link) && draft.count - previous.count >= Self.pasteMinimum
        guard pasted || Self.linkFinished(link, in: draft) else {
            // Still being typed: wait for more.
            task?.cancel(); task = nil; scheduledURL = nil
            return
        }
        schedule(link)
    }

    /// (Re)start the wait for `link`, then fetch it.
    private func schedule(_ link: String) {
        task?.cancel()
        scheduledURL = link
        task = Task { [weak self, debounce] in
            try? await Task.sleep(for: debounce)
            guard !Task.isCancelled, let self, self.forURL == link, LinkPreviewSetting.isOn(self.defaults),
                  !self.dismissed.contains(link) else { return }
            await self.run(link)
        }
    }

    /// "Add preview" tapped (a link with a query): fetched now.
    func addTapped() {
        guard let link = offeredURL, link == forURL, LinkPreviewSetting.isOn(defaults) else { return }
        offeredURL = nil
        task?.cancel()
        task = Task { [weak self] in await self?.run(link) }
    }

    private func run(_ link: String) async {
        attemptedURL = link
        loadingURL = link
        let fetch = self.fetch
        let running = Task { await fetch(link) }
        inflight = (link, running)
        let p = await running.value
        if inflight?.link == link { inflight = nil }
        guard !Task.isCancelled, forURL == link else { return }
        loadingURL = nil
        scheduledURL = nil
        // A failed fetch shows nothing (and is not tried again for this link in this draft).
        preview = p
    }

    /// The card's ×: no preview for that address in this draft (not fetched again).
    func dismiss() {
        if let u = forURL { dismissed.insert(u) }
        task?.cancel(); task = nil
        preview = nil; loadingURL = nil; scheduledURL = nil; offeredURL = nil
    }

    /// The text to send: the draft, with the preview inside it when one is ready for a link
    /// still in it. Never fetches or waits. (`reset` once it has gone out.)
    func text(for draft: String) -> String {
        guard LinkPreviewSetting.isOn(defaults), let p = preview, draft.contains(p.url) else { return draft }
        return LinkPreviewWire.attach(draft, p)
    }

    /// Send was pressed with no card yet (owner's call: sending never waits, and the preview still
    /// comes): the fetch for the draft's link that is running, or one started now for a link the
    /// person typed or pasted that may be fetched without a tap (`autoFetchAllowed`). The caller
    /// attaches its result to the sent message (`LatePreviewSender`). Nil: setting off, an edit,
    /// no link, the card removed, a fetch that already gave nothing, a link the app loaded, or a
    /// link with a query no provider rebuilds that "Add preview" was not tapped for.
    func pendingAtSend(_ draft: String, composing: Bool = true) -> LatePreviewPending? {
        guard composing, LinkPreviewSetting.isOn(defaults), preview == nil, let link = forURL,
              LinkPreviewWire.firstLink(in: draft) == link, !dismissed.contains(link) else { return nil }
        if let running = inflight, running.link == link {
            inflight = nil   // the send has it now: `reset` doesn't cancel it
            return LatePreviewPending(link: link, task: running.task)
        }
        guard typedURL == link, Self.autoFetchAllowed(link), attemptedURL != link else { return nil }
        attemptedURL = link
        let fetch = self.fetch
        return LatePreviewPending(link: link, task: Task { await fetch(link) })
    }

    func reset() {
        task?.cancel(); task = nil
        inflight?.task.cancel(); inflight = nil; typedURL = nil
        preview = nil; loadingURL = nil; scheduledURL = nil; offeredURL = nil
        forURL = nil; attemptedURL = nil; dismissed = []; lastDraft = ""
    }
}

/// A preview still being fetched when its message was sent (`ComposerLinkPreview.pendingAtSend`).
struct LatePreviewPending {
    let link: String
    let task: Task<LinkPreview?, Never>
}

/// A preview that arrives after its message was sent goes onto that message by an edit from the
/// sender's device, marked `late` so it isn't shown as "edited" (owner's call: "a user shouldn't
/// have to wait for it to load before hitting send"). Pure, so the logic tests cover it.
enum LatePreviewRule {
    /// The edited text that carries `preview`, from the message's text as it is now: nil when the
    /// link is no longer a link in the text (edited away), the message already has a preview, or
    /// the preview isn't for that link. Mentions are kept.
    static func editedText(current: String, link: String, preview: LinkPreview) -> String? {
        guard preview.url == link else { return nil }
        let (rest, existing) = LinkPreviewWire.separate(current)
        guard existing == nil, rest == current else { return nil }   // no preview trailer yet, readable or not
        let (visible, payload) = MentionCodec.decode(rest)
        guard LinkPreviewWire.linkTokens(in: visible).contains(link) else { return nil }
        var late = preview
        late.late = true
        let carried = LinkPreviewWire.attach(visible, late)
        guard carried != visible else { return nil }
        return MentionCodec.encode(carried, payload)
    }

    /// Did the edit that made `current` only add a preview to `previous`? Checked by the reader,
    /// never taken from the sender's word (`late` alone proves nothing): `previous` had no preview
    /// trailer, `current` without its preview is byte for byte `previous`, and the preview's address
    /// is a link in that text. `previous` nil (not seen before the edit): no.
    static func onlyAddedAPreview(previous: String?, current: String) -> Bool {
        guard let previous else { return false }
        let (before, hadPreview) = LinkPreviewWire.separate(previous)
        guard hadPreview == nil, Array(before.unicodeScalars) == Array(previous.unicodeScalars) else { return false }
        let (rest, preview) = LinkPreviewWire.separate(current)
        guard let preview, preview.late == true, Array(rest.unicodeScalars) == Array(previous.unicodeScalars) else { return false }
        return LinkPreviewWire.linkTokens(in: MentionCodec.decode(rest).visible).contains(preview.url)
    }

    /// "edited" under a message. Hidden only for an edit this device can see added nothing but a
    /// late preview (`onlyAddedAPreview`, against the text it saw before the edit, `EditBaseline`).
    /// Anything it can't check (it never saw the message unedited; it saw another edited version
    /// first, so the preview was replaced or the text changed) shows "edited".
    /// `key`: the message as this device knows it, never by its id alone (an id is chosen by the
    /// sender's device and could repeat in another conversation or skwod).
    static func showsEdited(key: EditBaseline.Key, isEdited: Bool, content: String, baseline: EditBaseline = .shared) -> Bool {
        let seen = baseline.note(key, isEdited: isEdited, content: content)
        guard isEdited else { return false }
        guard seen.firstEdited == nil || Array(seen.firstEdited!.unicodeScalars) == Array(content.unicodeScalars) else { return true }
        return !onlyAddedAPreview(previous: seen.unedited, current: content)
    }
}

/// What this device saw of a message before it was edited, so "edited" can be hidden only for an
/// edit it can check added nothing but a late preview (`LatePreviewRule.showsEdited`). In memory
/// only (nothing more is stored at rest): after a restart, or for a message first seen already
/// edited, the check can't be made and "edited" shows.
final class EditBaseline: @unchecked Sendable {
    /// Which message: its skwod, its conversation (`channel:<id>` / `dm:<id>`), its author and its
    /// id. A text seen under one key is never compared with an edit under another.
    struct Key: Hashable {
        var skwod: String
        var scope: String
        var author: String
        var id: String
    }

    private struct Seen {
        var author: String
        var text: String
    }

    static let shared = EditBaseline()
    private let lock = NSLock()
    private var unedited: [Key: Seen] = [:]
    private var firstEdited: [Key: Seen] = [:]
    private let limit: Int

    init(limit: Int = 20_000) { self.limit = limit }

    /// Notes `content` and returns the message's last unedited text and its first edited one seen,
    /// each only if it was seen from the same author.
    func note(_ key: Key, isEdited: Bool, content: String) -> (unedited: String?, firstEdited: String?) {
        lock.withLock {
            if unedited.count + firstEdited.count > limit { unedited = [:]; firstEdited = [:] }
            let now = Seen(author: key.author, text: content)
            if !isEdited { unedited[key] = now; firstEdited[key] = nil }
            else if firstEdited[key] == nil { firstEdited[key] = now }
            func same(_ s: Seen?) -> String? { s.flatMap { $0.author == key.author ? $0.text : nil } }
            return (same(unedited[key]), same(firstEdited[key]))
        }
    }
}
