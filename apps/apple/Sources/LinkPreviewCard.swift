import SwiftUI

/// A link preview as a card, in the style of the song card. Drawn only from what the sender
/// sent (the picture included): nothing is fetched to show it. A tap opens the address through
/// the usual "Open this link?" confirmation. `onRemove` adds the × the composer shows.
///
/// In a message (rich previews) the card carries enough of the post to read it there: a bar in the link
/// colour down its left edge, the origin host, who posted it, the title, the post's text over
/// several lines ("more" shows the rest) and the picture full width, with a play mark on a
/// video's cover. In the composer it stays compact (the keyboard leaves little room).
/// What it shows is `LinkPreviewShown`.
struct LinkPreviewCard: View {
    let preview: LinkPreview
    var loading = false
    var onRemove: (() -> Void)? = nil
    @Environment(\.openURL) private var openURL
    @State private var expanded = false
    /// The text's height as shown (cut at `collapsedLines` unless expanded), and in full.
    @State private var shownHeight: CGFloat = 0
    @State private var fullHeight: CGFloat = 0

    private var shown: LinkPreviewShown { LinkPreviewShown(preview) }
    private static let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)

    var body: some View {
        #if DEBUG
        let _ = PerfProbe.hit(.media)
        #endif
        Group {
            if onRemove != nil { compact } else { full }
        }
        .frame(maxWidth: 380, alignment: .leading)
        .background(.white.opacity(0.05), in: Self.shape)
        .overlay(Self.shape.strokeBorder(.skAccent.opacity(0.25), lineWidth: 1))
        .contentShape(Self.shape)
        .onTapGesture {
            // In a message: the confirmation (`ConfirmLinks`) shows the full address first.
            if onRemove == nil, let url = URL(string: preview.url) { openURL(url) }
        }
        .accessibilityElement(children: .combine)
        .accessibilityHint(onRemove == nil ? "Opens the link after asking" : "")
    }

    /// In a message.
    private var full: some View {
        let s = shown
        return VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: s.host)
                .font(.skMicro).foregroundStyle(.white.opacity(0.45)).lineLimit(1)
            if !s.author.isEmpty {
                Text(verbatim: s.author).font(.skCaption.weight(.semibold)).foregroundStyle(.white.opacity(0.85)).lineLimit(1)
            }
            if !s.title.isEmpty {
                Text(verbatim: s.title).font(.skSubhead.weight(.semibold)).foregroundStyle(LinkSafety.linkColor).lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !s.body.isEmpty {
                Text(verbatim: s.body).font(.skCaption).foregroundStyle(.white.opacity(0.72))
                    .lineLimit(expanded ? nil : LinkPreviewShown.collapsedLines)
                    .fixedSize(horizontal: false, vertical: true)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { shownHeight = $0 }
                    // `needsMore` guesses short (28 characters a line); a wide card holds twice
                    // that. The whole text, measured unseen at the same width, says whether the
                    // limit really cut it, so "more" never opens nothing.
                    .background(alignment: .top) {
                        if s.needsMore {
                            Text(verbatim: s.body).font(.skCaption)
                                .fixedSize(horizontal: false, vertical: true)
                                .hidden()
                                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { fullHeight = $0 }
                        }
                    }
                if s.needsMore && (expanded || fullHeight > shownHeight + 1) {
                    Button(expanded ? "less" : "more") { expanded.toggle() }
                        .buttonStyle(.plain)
                        .font(.skCaption.weight(.semibold)).foregroundStyle(LinkSafety.linkColor)
                        .accessibilityLabel(expanded ? "Show less of the post" : "Show all of the post")
                }
            }
            if let data = preview.image, let cg = LinkPreviewCard.decodeCG(data) {
                // Full width, in the picture's own shape kept between 1.2:1 and 2:1.
                Color.clear
                    .frame(maxWidth: .infinity)
                    .aspectRatio(min(2, max(1.2, CGFloat(cg.width) / CGFloat(max(cg.height, 1)))), contentMode: .fit)
                    .overlay { Image(decorative: cg, scale: 1).resizable().scaledToFill() }
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay {
                        if s.video {
                            Image(systemName: "play.fill").font(.system(size: 18, weight: .bold)).foregroundStyle(.white)
                                .frame(width: 44, height: 44).background(.black.opacity(0.55), in: Circle())
                                .accessibilityLabel("Video")
                        }
                    }
                    .padding(.top, 4)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 10)
        .padding(.leading, 13)
        .padding(.trailing, 10)
        // The bar down the left edge, as tall as the card.
        .overlay(alignment: .leading) { Rectangle().fill(LinkSafety.linkColor.opacity(0.85)).frame(width: 3) }
        .clipShape(Self.shape)
    }

    /// In the composer, above the field: as before, with its ×.
    private var compact: some View {
        let s = shown
        return HStack(alignment: .top, spacing: 10) {
            if let data = preview.image, let image = LinkPreviewCard.decode(data) {
                image.resizable().scaledToFill()
                    .frame(width: 56, height: 56)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: s.author.isEmpty ? s.host : "\(s.host) · \(s.author)")
                    .font(.skMicro).foregroundStyle(.white.opacity(0.45)).lineLimit(1)
                if !s.title.isEmpty {
                    Text(verbatim: s.title).font(.skSubhead.weight(.semibold)).foregroundStyle(LinkSafety.linkColor).lineLimit(2)
                }
                if !s.body.isEmpty {
                    Text(verbatim: s.body).font(.skCaption).foregroundStyle(.white.opacity(0.6)).lineLimit(2)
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
    }

    /// The sender's picture, decoded small (`SafeImage.decode` refuses anything odd).
    static func decode(_ data: Data) -> Image? {
        decodeCG(data).map { Image(decorative: $0, scale: 1) }
    }

    static func decodeCG(_ data: Data) -> CGImage? {
        guard data.count <= LinkPreview.maxImageBytes else { return nil }
        return SafeImage.decode(data, maxEdge: 300)
    }
}
