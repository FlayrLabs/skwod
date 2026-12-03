import SwiftUI

/// Catches every link tap beneath it and asks before opening, showing the full address.
struct ConfirmLinks: ViewModifier {
    @State private var pending: URL?
    @Environment(\.openURL) private var systemOpen

    func body(content: Content) -> some View {
        content
            .environment(\.openURL, OpenURLAction { url in
                // Anything that is not a web/mail address is dropped, not handed to the system.
                if LinkSafety.isOpenable(url) { pending = url }
                return .handled
            })
            .alert("Open this link?",
                   isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
                   presenting: pending) { url in
                Button("Open") { systemOpen(url) }
                Button("Copy address") { Clipboard.copy(LinkSafety.display(url)) }
                Button("Cancel", role: .cancel) {}
            } message: { url in
                Text("\(LinkSafety.display(url))\n\nThis link was sent in a message. Open it only if you recognise the address.")
            }
    }
}

extension View {
    /// Links under this view show a confirmation with their real address before opening.
    func confirmingLinks() -> some View { modifier(ConfirmLinks()) }
}
