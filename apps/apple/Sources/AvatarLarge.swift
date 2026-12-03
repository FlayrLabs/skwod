import SwiftUI

/// A message author's picture that opens large on a tap; a tap anywhere closes it. The Android
/// app has the same (`TappableAvatar`).
struct TappableAvatar: View {
    let key: String?
    let name: String
    var size: CGFloat = 40
    @State private var open = false

    var body: some View {
        Button { open = true } label: {
            AvatarImage(key: key, name: name, size: size)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("View \(name)'s picture")
        #if os(iOS)
        .fullScreenCover(isPresented: $open) {
            AvatarLargeView(key: key, name: name) { open = false }
                .presentationBackground(.black.opacity(0.6))
        }
        #else
        .sheet(isPresented: $open) {
            AvatarLargeView(key: key, name: name) { open = false }
                .frame(minWidth: 360, minHeight: 380)
        }
        #endif
    }
}

/// The picture large, with the name under it.
struct AvatarLargeView: View {
    let key: String?
    let name: String
    let onClose: () -> Void

    /// Avatars are stored at 256 px (`AvatarStore.side`): bigger than this is only blur.
    static let side: CGFloat = 280

    var body: some View {
        VStack(spacing: 14) {
            AvatarImage(key: key, name: name, size: Self.side)
            Text(name).font(.skHeadline).foregroundStyle(.white)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .contentShape(Rectangle())
        .onTapGesture { onClose() }
        .accessibilityAddTraits(.isButton)
        .accessibilityHint("Tap to close")
        #if os(macOS)
        .onExitCommand { onClose() }
        #endif
    }
}
