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
/// a message carries a preview only if the card was already there.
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
            attemptedURL = nil
            task?.cancel(); task = nil
            preview = nil; loadingURL = nil; scheduledURL = nil; offeredURL = nil
        }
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
        let p = await fetch(link)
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

    func reset() {
        task?.cancel(); task = nil
        preview = nil; loadingURL = nil; scheduledURL = nil; offeredURL = nil
        forURL = nil; attemptedURL = nil; dismissed = []; lastDraft = ""
    }
}
