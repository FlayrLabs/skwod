import SwiftUI

// Next version: each account's own text size, font and letter spacing in conversations
// (`TextLook`). Applied to the message list, the names in it and the composer; the headers, the
// sidebar and fixed layouts (chess, cards) keep the app's type, so nothing there truncates
// differently.

private struct TextLookKey: EnvironmentKey {
    static let defaultValue = TextLook.standard
}

private struct ChatTextScaleKey: EnvironmentKey {
    static let defaultValue: CGFloat = 1
}

extension EnvironmentValues {
    /// The look of the account on screen (`TextLookRoot`).
    var textLook: TextLook {
        get { self[TextLookKey.self] }
        set { self[TextLookKey.self] = newValue }
    }

    /// The Mac's size step for conversation text (1: the app's own; iPhone and iPad move the
    /// Dynamic Type size instead).
    var chatTextScale: CGFloat {
        get { self[ChatTextScaleKey.self] }
        set { self[ChatTextScaleKey.self] = newValue }
    }
}

extension Font {
    /// Message text in a conversation, at the account's size on the Mac (`chatTextScale`).
    static func skChatBody(_ scale: CGFloat) -> Font {
        #if os(macOS)
        scale == 1 ? .skBody : .system(size: 14 * scale)
        #else
        .skBody
        #endif
    }

    /// A name above messages, likewise.
    static func skChatName(_ scale: CGFloat) -> Font {
        #if os(macOS)
        scale == 1 ? .skName : .system(size: 14 * scale, weight: .semibold)
        #else
        .skName
        #endif
    }
}

/// Re-read when a look is changed (the looks themselves are in the defaults, per account).
@MainActor @Observable
final class TextLookStore {
    static let shared = TextLookStore()
    private(set) var revision = 0

    func look(workspaceId: String?, userId: String?) -> TextLook {
        _ = revision
        return TextLook.load(workspaceId: workspaceId, userId: userId)
    }

    func set(_ look: TextLook, workspaceId: String?, userId: String?) {
        TextLook.save(look, workspaceId: workspaceId, userId: userId)
        revision &+= 1
    }
}

/// Hands the look of the account on screen to everything under the app's root.
struct TextLookRoot: ViewModifier {
    @EnvironmentObject private var app: AppState

    func body(content: Content) -> some View {
        content.environment(\.textLook, TextLookStore.shared.look(workspaceId: app.current?.id, userId: app.current?.userId))
    }
}

/// The look on a part of a conversation. `sizes`: false on the iPhone's message list, where
/// `ChatTextPinch` adds the size step to the pinched size itself.
struct ChatTextLook: ViewModifier {
    var sizes = true
    @Environment(\.textLook) private var look

    func body(content: Content) -> some View {
        content
            #if os(iOS)
            .transformEnvironment(\.dynamicTypeSize) { if sizes { $0 = look.shifted($0) } }
            #else
            .environment(\.chatTextScale, look.macScale)
            #endif
            .fontDesign(look.family.design)
            .tracking(look.spacing.tracking)
    }
}

extension View {
    /// Back to the app's own font design and letter spacing inside a conversation: cards and
    /// fixed layouts (the chess panel, songs, link previews, attachments) keep their look.
    func appTextLook() -> some View { fontDesign(nil).tracking(0) }
}

/// Profile → Appearance: the account's text size, font and letter spacing, with a preview.
struct AppearanceSettings: View {
    @EnvironmentObject private var app: AppState

    var body: some View {
        let wid = app.current?.id
        let uid = app.current?.userId
        let look = TextLookStore.shared.look(workspaceId: wid, userId: uid)
        let set: (TextLook) -> Void = { TextLookStore.shared.set($0, workspaceId: wid, userId: uid) }
        VStack(alignment: .leading, spacing: 12) {
            SectionHeader(title: "Appearance", systemImage: "textformat.size")
            Text("How text looks to you in conversations. Only you see it, in this account.")
                .font(.skMicro).foregroundStyle(.white.opacity(0.45))
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 10) {
                Text("Text size").foregroundStyle(.white)
                Spacer()
                Image(systemName: "textformat.size.smaller").foregroundStyle(.white.opacity(0.5))
                Slider(value: Binding(get: { Double(look.size) },
                                      set: { var l = look; l.size = TextLook.clampSize(Int($0.rounded())); if l != look { set(l) } }),
                       in: Double(TextLook.sizes.lowerBound)...Double(TextLook.sizes.upperBound), step: 1)
                    .frame(maxWidth: 200)
                    .accessibilityLabel("Text size")
                    .accessibilityIdentifier("appearance.textSize")
                Image(systemName: "textformat.size.larger").foregroundStyle(.white.opacity(0.5))
            }

            HStack(spacing: 10) {
                Text("Font").foregroundStyle(.white)
                Spacer()
                Picker("Font", selection: Binding(get: { look.family }, set: { var l = look; l.family = $0; set(l) })) {
                    ForEach(TextLook.Family.allCases, id: \.self) { Text($0.label).tag($0) }
                }
                .labelsHidden().pickerStyle(.menu).tint(.skAccent)
                .accessibilityIdentifier("appearance.font")
            }

            HStack(spacing: 10) {
                Text("Letter spacing").foregroundStyle(.white)
                Spacer()
                Picker("Letter spacing", selection: Binding(get: { look.spacing }, set: { var l = look; l.spacing = $0; set(l) })) {
                    ForEach(TextLook.Spacing.allCases, id: \.self) { Text($0.label).tag($0) }
                }
                .labelsHidden().pickerStyle(.segmented).frame(maxWidth: 220)
                .accessibilityIdentifier("appearance.spacing")
            }

            Text("The quick brown fox jumps over the lazy dog.")
                .foregroundStyle(.white.opacity(0.92))
                .padding(.horizontal, 12).padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .modifier(TextLookPreview())
                .environment(\.textLook, look)
                .accessibilityIdentifier("appearance.preview")

            if !look.isStandard {
                Button("Back to the standard look") { set(.standard) }
                    .font(.skSubhead)
                    .buttonStyle(.glass).controlSize(.small).tint(.skAccent)
                    .accessibilityIdentifier("appearance.reset")
            }

            #if os(iOS)
            ChatTextSizeSettings()
            #endif
        }
        .font(.skSubhead)
        .padding(16)
        .glassEffect(.regular, in: .rect(cornerRadius: 20, style: .continuous))
    }
}

/// The preview line: the look as a conversation shows it (on the Mac, at its scale).
private struct TextLookPreview: ViewModifier {
    @Environment(\.textLook) private var look

    func body(content: Content) -> some View {
        content
            .font(.skChatBody(look.macScale))
            .modifier(ChatTextLook())
    }
}
