import SwiftUI

/// The Mac's reactions for one message: the quick reactions in a row (as on the iPhone's action
/// sheet), and a "+" that opens the full emoji grid in place. A Mac menu can only stack items
/// in a column, so the reactions live here, in a popover or at the top of the long-press actions.
struct QuickReactionRow: View {
    /// Did I already react with it (drawn highlighted, as on the iPhone)?
    let mine: (String) -> Bool
    let onPick: (String) -> Void
    /// "+": show the full picker.
    let onMore: () -> Void

    var body: some View {
        HStack(spacing: 4) {
            ForEach(quickReactions, id: \.self) { e in
                Button { onPick(e) } label: {
                    Text(e).font(.system(size: 22))
                        .frame(width: 34, height: 34)
                        .background(mine(e) ? Color.skAccent.opacity(0.28) : .white.opacity(0.07), in: Circle())
                }
                .buttonStyle(SkRowButtonStyle(cornerRadius: 17))
                .help(EmojiCatalog.name(e))
                .accessibilityLabel("React \(e)")
            }
            Button(action: onMore) {
                Image(systemName: "plus").font(.system(size: 14, weight: .semibold)).foregroundStyle(.white.opacity(0.8))
                    .frame(width: 34, height: 34)
                    .background(.white.opacity(0.07), in: Circle())
            }
            .buttonStyle(SkRowButtonStyle(cornerRadius: 17))
            .help("More reactions")
            .accessibilityLabel("More reactions")
            .accessibilityIdentifier("reactions.more")
        }
        .fixedSize()
        .accessibilityIdentifier("reactions.quick")
    }
}

/// "Add Reaction…" on the Mac: the quick row, or (after "+") the full grid. Closes on a pick.
struct ReactionPickerPopover: View {
    let mine: (String) -> Bool
    let onPick: (String) -> Void
    @State private var full = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        if full {
            EmojiPickerView(onPick: onPick)
                .frame(width: 360, height: 380)
        } else {
            QuickReactionRow(mine: mine, onPick: { onPick($0); dismiss() }, onMore: { full = true })
                .padding(8)
        }
    }
}
