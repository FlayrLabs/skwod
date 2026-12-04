import SwiftUI

/// The composer and everything that changes as the draft does: the mention suggestions, the
/// link-preview chip, the reply/edit banner, "typing…". Its own view, so a keystroke redraws
/// this — never the chat surface or the message list above it (`ChatSurface` passes the draft
/// through as a binding and does not read it).
struct ChatComposerArea: View {
    @Binding var draft: String
    var sending: Bool
    var sendError: String?
    var placeholder: String
    /// The text goes out (true), or stays in the composer (false).
    var onSend: (String) -> Bool
    var canSend: () -> Bool
    var uploading: Bool
    var onSendFile: ((URL) -> Void)?
    var onSendMusic: ((MusicTrack) -> Void)?
    var onSendImage: ((Data) -> Void)?
    @Binding var staged: [StagedAttachment]
    var notice: AnyView?
    var composingBanner: (text: String, isEdit: Bool)?
    var onCancelCompose: (() -> Void)?
    var conversationId: String
    var onIntake: ([Result<StagedAttachment, ComposerIntake.Problem>]) -> Void
    /// Something went out: the list goes to the bottom.
    var onSent: () -> Void

    @Environment(\.typingCenter) private var typing
    @Environment(\.messageExtras) private var surfaceExtras
    /// Who the draft mentions so far (ranges into the draft).
    @State private var mentionPayload = MentionPayload()
    /// Build 54: the preview for a link in the draft (fetched here, on the sender's device, only
    /// when the person taps "Add preview").
    @StateObject private var linkPreview = ComposerLinkPreview()
    @State private var mentionHighlight = 0

    var body: some View {
        #if DEBUG
        let _ = PerfProbe.hit(.composer)
        #endif
        VStack(spacing: 0) {
            if let notice { notice }
            if !mentionMatches.isEmpty {
                MentionSuggestions(matches: mentionMatches, highlighted: min(mentionHighlight, mentionMatches.count - 1),
                                   onPick: pickMention)
            }
            if let typing { TypingIndicatorBar(center: typing) }
            if let banner = composingBanner {
                ComposeBanner(text: banner.text, isEdit: banner.isEdit, onCancel: { onCancelCompose?() })
            }
            if composingBanner?.isEdit != true {
                if let p = linkPreview.preview {
                    LinkPreviewCard(preview: p, onRemove: { linkPreview.dismiss() })
                        .padding(.horizontal, 12).padding(.top, 6)
                } else if linkPreview.loadingURL != nil {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Adding preview…").font(.skCaption).foregroundStyle(.white.opacity(0.5))
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16).padding(.top, 6)
                } else if linkPreview.offeredURL != nil {
                    // Nothing is fetched until this is tapped (the page would see this device's IP).
                    Button { linkPreview.addTapped() } label: {
                        Label("Add preview", systemImage: "link")
                            .font(.skCaption.weight(.semibold)).foregroundStyle(.white.opacity(0.75))
                            .padding(.horizontal, 10).padding(.vertical, 5)
                            .background(.white.opacity(0.06), in: Capsule())
                            .overlay(Capsule().strokeBorder(.skAccent.opacity(0.25), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 14).padding(.top, 6)
                    .accessibilityIdentifier("composer.addPreview")
                }
            }
            ChatComposer(draft: $draft, sending: sending, sendError: sendError,
                         placeholder: placeholder, onSend: sendWithMentions, canSend: canSend,
                         uploading: uploading, onSendFile: onSendFile, onSendMusic: onSendMusic,
                         onSendImage: onSendImage, staged: $staged,
                         mentionKey: mentionKey,
                         onIntake: onIntake)
        }
        .onChange(of: conversationId) { _, _ in
            typing?.stoppedTyping()
            mentionPayload = MentionPayload()
            linkPreview.reset()
        }
        // "Typing…" goes out while the user types here (throttled; nothing for an empty draft).
        .onChange(of: draft) { _, now in
            typing?.draftChanged(now)
            // Edited around a mention: keep only the ones still exactly in the text.
            if !mentionPayload.isEmpty {
                mentionPayload = MentionAutocomplete.reconcile(mentionPayload, draft: now, names: mentionNames)
            }
            mentionHighlight = 0
            linkPreview.draftChanged(now)
        }
        .onDisappear { typing?.stoppedTyping() }
        // The first "Add preview" ever: what it does, before anything is fetched.
        .alert("Add a link preview?", isPresented: Binding(get: { linkPreview.explaining },
                                                          set: { if !$0 && linkPreview.explaining { linkPreview.explanationAnswered(add: false) } })) {
            Button("Add preview") { linkPreview.explanationAnswered(add: true) }
            Button("Not now", role: .cancel) { linkPreview.explanationAnswered(add: false) }
        } message: {
            Text(LinkPreviewSetting.explanation)
        }
    }

    /// Each mentionable member's token source (what an "@…" in the draft must read).
    private var mentionNames: [String: String] {
        Dictionary(surfaceExtras.mentionable.map { ($0.userId, MentionAutocomplete.tokenSource(name: $0.name, username: $0.username)) },
                   uniquingKeysWith: { a, _ in a })
    }

    /// Members matching the "@…" being typed (nothing when not in one, or none to mention).
    private var mentionMatches: [MentionCandidate] {
        guard !surfaceExtras.mentionable.isEmpty, let q = MentionAutocomplete.activeQuery(in: draft) else { return [] }
        return MentionAutocomplete.matches(q.query, in: surfaceExtras.mentionable)
    }

    private func pickMention(_ m: MentionCandidate) {
        guard let q = MentionAutocomplete.activeQuery(in: draft) else { return }
        draft = MentionComposer.pick(m, draft: draft, at: q.at, payload: &mentionPayload)
        mentionHighlight = 0
    }

    /// Arrow keys / Return / Tab while the popup is up (Mac). True = handled.
    private func mentionKey(_ key: KeyEquivalent) -> Bool {
        let matches = mentionMatches
        guard !matches.isEmpty else { return false }
        switch key {
        case .upArrow: mentionHighlight = max(0, mentionHighlight - 1)
        case .downArrow: mentionHighlight = min(matches.count - 1, mentionHighlight + 1)
        case .return, .tab: pickMention(matches[min(mentionHighlight, matches.count - 1)])
        default: return false
        }
        return true
    }

    /// The text goes out with who it mentions inside it (`MentionCodec`; end to end).
    private func sendWithMentions() {
        typing?.stoppedTyping()
        let payload = MentionAutocomplete.reconcile(mentionPayload, draft: draft, names: mentionNames)
        // (Nothing is taken from the composer unless it goes out.)
        // The link preview (if any) sits before the mentions trailer (`LinkPreviewWire`); an
        // edit carries none.
        let text = composingBanner?.isEdit == true ? draft : linkPreview.text(for: draft)
        guard onSend(payload.isEmpty ? text : MentionCodec.encode(text, payload)) else { return }
        mentionPayload = MentionPayload()
        linkPreview.reset()
        // Sending always goes to the bottom (now, and again when the message shows up).
        onSent()
    }
}

extension View {
    /// `.onChange(of: draft)` for a conversation view that owns the draft, without its own body
    /// reading it: the change is observed in a child, so a keystroke does not redraw the
    /// conversation (its member lists, its message rows) — only the composer.
    func onDraftChange(_ draft: Binding<String>, perform: @escaping (String) -> Void) -> some View {
        background(DraftObserver(draft: draft, perform: perform))
    }
}

private struct DraftObserver: View {
    @Binding var draft: String
    let perform: (String) -> Void
    var body: some View {
        Color.clear.frame(width: 0, height: 0)
            .accessibilityHidden(true)
            .onChange(of: draft) { _, now in perform(now) }
    }
}
