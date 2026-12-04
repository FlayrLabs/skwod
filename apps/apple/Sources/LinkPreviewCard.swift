import SwiftUI

/// A link preview as a card, in the style of the song card. Drawn only from what the sender
/// sent (the picture included): nothing is fetched to show it. A tap opens the address through
/// the usual "Open this link?" confirmation. `onRemove` adds the × the composer shows.
struct LinkPreviewCard: View {
    let preview: LinkPreview
    var loading = false
    var onRemove: (() -> Void)? = nil
    @Environment(\.openURL) private var openURL

    /// The origin line: always the real host of the address the card opens (never the page's
    /// own name for itself, which the page or the sender chooses).
    private var host: String { LinkPreviewWire.originHost(preview.url) ?? preview.url }

    var body: some View {
        #if DEBUG
        let _ = PerfProbe.hit(.media)
        #endif
        HStack(alignment: .top, spacing: 10) {
            if let data = preview.image, let image = LinkPreviewCard.decode(data) {
                image.resizable().scaledToFill()
                    .frame(width: 56, height: 56)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: host)
                    .font(.skMicro).foregroundStyle(.white.opacity(0.45)).lineLimit(1)
                if !preview.title.isEmpty {
                    Text(verbatim: preview.title).font(.skSubhead.weight(.semibold)).foregroundStyle(LinkSafety.linkColor).lineLimit(2)
                }
                if !preview.summary.isEmpty {
                    Text(verbatim: preview.summary).font(.skCaption).foregroundStyle(.white.opacity(0.6)).lineLimit(2)
                }
            }
            Spacer(minLength: 0)
            if let onRemove {
                Button(action: onRemove) {
                    Image(systemName: "xmark.circle.fill").font(.system(size: 18)).foregroundStyle(.white.opacity(0.5))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Don't send this preview")
            }
        }
        .padding(10)
        .frame(maxWidth: 380, alignment: .leading)
        .background(.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(.skAccent.opacity(0.25), lineWidth: 1))
        .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .onTapGesture {
            // In a message: the confirmation (`ConfirmLinks`) shows the full address first.
            if onRemove == nil, let url = URL(string: preview.url) { openURL(url) }
        }
        .accessibilityElement(children: .combine)
        .accessibilityHint(onRemove == nil ? "Opens the link after asking" : "")
    }

    /// The sender's picture, decoded small (`SafeImage.decode` refuses anything odd).
    static func decode(_ data: Data) -> Image? {
        guard data.count <= LinkPreview.maxImageBytes, let cg = SafeImage.decode(data, maxEdge: 300) else { return nil }
        return Image(decorative: cg, scale: 1)
    }
}
