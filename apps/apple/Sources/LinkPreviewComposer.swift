import Foundation
import Combine

/// Composer: the preview for the first https link in the draft — fetched ONLY when the person
/// asks for it (build 54 review). Typing or pasting a link fetches nothing: an "Add preview"
/// chip is offered (while "Link previews" is on), and a tap on it fetches the page; the card
/// then shows above the field with its ×. The very first tap explains what that does
/// (`LinkPreviewSetting.explanation`) and fetches only after "Add preview" there. Sending never
/// fetches: a message carries a preview only if the card was already added.
@MainActor final class ComposerLinkPreview: ObservableObject {
    /// The card that goes with the next send (added by the person, not removed).
    @Published private(set) var preview: LinkPreview?
    /// Being fetched right now (after a tap).
    @Published private(set) var loadingURL: String?
    /// The link the "Add preview" chip offers; nil: no chip.
    @Published private(set) var offeredURL: String?
    /// The one-time explanation is up (asked by the first tap).
    @Published var explaining = false

    typealias Fetch = @Sendable (String) async -> LinkPreview?
    private let fetch: Fetch
    private let defaults: UserDefaults
    private var dismissed: Set<String> = []
    private var task: Task<Void, Never>?
    private var forURL: String?

    init(fetch: @escaping Fetch = { await LinkPreviewFetcher.preview(for: $0) }, defaults: UserDefaults = .standard) {
        self.fetch = fetch
        self.defaults = defaults
    }

    /// The draft changed: offer a chip for its first link. Never fetches.
    func draftChanged(_ draft: String) {
        let link = LinkPreviewSetting.isOn(defaults) ? LinkPreviewWire.firstLink(in: draft) : nil
        guard link != forURL else { return }
        forURL = link
        task?.cancel(); task = nil
        preview = nil; loadingURL = nil; explaining = false
        offeredURL = link.flatMap { dismissed.contains($0) ? nil : $0 }
    }

    /// "Add preview" tapped. The first time ever: the explanation instead of a fetch.
    func addTapped() {
        guard offeredURL != nil, LinkPreviewSetting.isOn(defaults) else { return }
        if !LinkPreviewSetting.explained(defaults) { explaining = true; return }
        startFetch()
    }

    /// The explanation's answer: "Add preview" (remembered, then fetched) or "Not now" (nothing
    /// fetched; the chip stays, and the next tap explains again).
    func explanationAnswered(add: Bool) {
        explaining = false
        guard add else { return }
        LinkPreviewSetting.markExplained(defaults)
        startFetch()
    }

    private func startFetch() {
        guard let link = offeredURL, LinkPreviewSetting.isOn(defaults) else { return }
        offeredURL = nil
        loadingURL = link
        task?.cancel()
        task = Task { [weak self, fetch] in
            let p = await fetch(link)
            guard !Task.isCancelled, let self, self.forURL == link else { return }
            self.loadingURL = nil
            self.preview = p
        }
    }

    /// The card's ×: no preview (and no chip) for that address in this draft.
    func dismiss() {
        if let u = forURL { dismissed.insert(u) }
        task?.cancel(); task = nil
        preview = nil; loadingURL = nil; offeredURL = nil
    }

    /// The text to send: the draft, with the preview inside it when one was ADDED for a link
    /// still in it. Never fetches. (`reset` once it has gone out.)
    func text(for draft: String) -> String {
        guard LinkPreviewSetting.isOn(defaults), let p = preview, draft.contains(p.url) else { return draft }
        return LinkPreviewWire.attach(draft, p)
    }

    func reset() {
        task?.cancel(); task = nil
        preview = nil; loadingURL = nil; offeredURL = nil; forURL = nil; dismissed = []; explaining = false
    }
}
