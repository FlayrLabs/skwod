import SwiftUI

// Build 55: one type scale for the whole app, and one pressed / hover state for custom rows.
//
// The system font everywhere (SF Pro). The Mac looked off because the semantic styles are much
// smaller there (`.caption` 10 pt, `.subheadline` 11 pt, `.body` 13 pt) and sat next to fixed
// 15 pt names and rows. Every text now uses one of these tokens. On iPhone they are text styles,
// so Dynamic Type still scales them; on the Mac they are fixed sizes a step above the system's,
// the density of a desktop chat app. Android uses the same scale (Theme.kt).
//
//  token        role                                  iPhone            Mac
//  skLargeTitle big screen titles                     28 bold (title)   24 bold
//  skTitle      sheet / section titles                22 (title2)       20
//  skTitle3     card titles                           20 (title3)       17
//  skHeadline   headers, channel title                17 semibold       15 semibold
//  skBody       message text, list rows, menus        16 (callout)      14
//  skSubhead    secondary rows, settings detail       15 (subheadline)  13
//  skFootnote   meta lines                            13 (footnote)     12
//  skCaption    timestamps, labels                    12 (caption)      11
//  skMicro      badges, tiny labels                   11 (caption2)     10.5
extension Font {
    #if os(macOS)
    static let skLargeTitle = Font.system(size: 24, weight: .bold)
    static let skTitle = Font.system(size: 20)
    static let skTitle3 = Font.system(size: 17)
    static let skHeadline = Font.system(size: 15, weight: .semibold)
    static let skBody = Font.system(size: 14)
    static let skSubhead = Font.system(size: 13)
    static let skFootnote = Font.system(size: 12)
    static let skCaption = Font.system(size: 11)
    static let skMicro = Font.system(size: 10.5)
    #else
    static let skLargeTitle = Font.title.weight(.bold)
    static let skTitle = Font.title2
    static let skTitle3 = Font.title3
    static let skHeadline = Font.headline
    static let skBody = Font.callout
    static let skSubhead = Font.subheadline
    static let skFootnote = Font.footnote
    static let skCaption = Font.caption
    static let skMicro = Font.caption2
    #endif

    /// A person's name above their messages and in rows.
    static var skName: Font { skBody.weight(.semibold) }
}

/// Spacing that differs by platform: the Mac is a pointer UI and runs denser.
enum SkMetrics {
    #if os(macOS)
    static let rowVertical: CGFloat = 4
    static let rowHorizontal: CGFloat = 8
    static let menuRowHeight: CGFloat = 28
    #else
    static let rowVertical: CGFloat = 7
    static let rowHorizontal: CGFloat = 10
    static let menuRowHeight: CGFloat = 48
    #endif
}

/// A custom row or menu item that answers the finger and the pointer: a soft highlight while
/// pressed (iPhone and Mac) and while hovered (Mac). For rows drawn by the app itself — the
/// system's own `Menu` and `contextMenu` already do this.
struct SkRowButtonStyle: ButtonStyle {
    var cornerRadius: CGFloat = 10
    var destructive = false
    /// A menu item: padded, full width, leading.
    var menuItem = false

    func makeBody(configuration: Configuration) -> some View {
        SkRowBody(configuration: configuration, cornerRadius: cornerRadius, destructive: destructive, menuItem: menuItem)
    }

    private struct SkRowBody: View {
        let configuration: ButtonStyleConfiguration
        let cornerRadius: CGFloat
        let destructive: Bool
        let menuItem: Bool
        @State private var hovering = false
        @Environment(\.isEnabled) private var enabled

        var body: some View {
            configuration.label
                .padding(.horizontal, menuItem ? 10 : 0)
                .frame(maxWidth: menuItem ? .infinity : nil, minHeight: menuItem ? SkMetrics.menuRowHeight : nil, alignment: .leading)
                .contentShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
                .background(
                    RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                        .fill(fill)
                )
                .opacity(enabled ? 1 : 0.45)
                .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
                .animation(.easeOut(duration: 0.12), value: hovering)
                #if os(macOS)
                .onHover { hovering = enabled && $0 }
                #endif
        }

        private var fill: Color {
            let tint: Color = destructive ? .red : .white
            if configuration.isPressed { return tint.opacity(destructive ? 0.18 : 0.14) }
            if hovering { return tint.opacity(destructive ? 0.10 : 0.08) }
            return .clear
        }
    }
}

extension ButtonStyle where Self == SkRowButtonStyle {
    /// Pressed + hover highlight for custom rows and menu items.
    static var skRow: SkRowButtonStyle { SkRowButtonStyle() }
    /// A padded, full-width menu item with the same highlight.
    static var skMenuItem: SkRowButtonStyle { SkRowButtonStyle(cornerRadius: 6, menuItem: true) }
}

/// The verified mark: a small outlined shield with a check, in a muted grey — never green and
/// never round, so it can't be read as the presence dot. Spoken as "Verified". Shown only where
/// it helps (`ContactTrust.verifiedShown`).
struct VerifiedGlyph: View {
    var size: CGFloat = 11
    var body: some View {
        Image(systemName: "checkmark.shield")
            .font(.system(size: size, weight: .medium))
            .foregroundStyle(.white.opacity(0.5))
            .accessibilityLabel("Verified")
    }
}
