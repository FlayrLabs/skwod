import SwiftUI

/// Build 55: in a channel or a group, the members whose new security key is on hold FOR THIS
/// USER get a small note by their name ("<Name>'s new key is on hold for you"); tapping it
/// offers what the direct conversation's banner offers. Everyone else chats as usual.
@MainActor
enum KeyHoldMembers {
    /// Of `userIds` (the authors on screen, not me), the ones whose key change is on hold here
    /// — each with the fingerprint of the key set its note is drawn for (`IdentityHold.Shown`):
    /// the decision is made for exactly that, never for whatever is listed at the tap.
    static func held(_ client: SkwodClient, among userIds: [String], me: String?) async -> IdentityHold.Shown {
        var out = IdentityHold.Shown()
        for uid in Set(userIds).prefix(64) where uid != me && !uid.isEmpty {
            let status = await client.contactStatus(userId: uid)
            if status.sendsHeld { out.note(uid, fingerprint: status.acceptFingerprint) }
        }
        return out
    }
}

/// The decision sheet behind a channel / group note: the banner's words and its actions.
struct KeyHoldActions: ViewModifier {
    @EnvironmentObject private var app: AppState
    /// The member the note was tapped for (nil: nothing shown).
    @Binding var userId: String?
    let name: (String) -> String
    /// What the note was drawn for (captured when the held members were read).
    let shown: IdentityHold.Shown
    var onDecided: () -> Void = {}
    @State private var verifyFor: String?
    @State private var confirmFor: String?
    @State private var problem: String?
    /// The fingerprint the note was drawn for, frozen when the note is tapped (`userId` set).
    @State private var frozen: String?

    func body(content: Content) -> some View {
        content
            .onChange(of: userId) { _, uid in frozen = uid.flatMap { shown.fingerprint($0) } }
            .confirmationDialog(userId.map { IdentityHold.title(name: name($0)) } ?? "",
                                isPresented: Binding(get: { userId != nil }, set: { if !$0 { userId = nil } }),
                                titleVisibility: .visible, presenting: userId) { uid in
                Button(IdentityHold.verifyLabel) { verifyFor = uid }
                Button(IdentityHold.acceptLabel) { confirmFor = uid }
                Button(IdentityHold.blockLabel, role: .destructive) { Task { await decide(uid, accept: false) } }
                Button("Cancel", role: .cancel) {}
            } message: { uid in
                Text(IdentityHold.body(name: name(uid)))
            }
            // Accept asks once.
            .confirmationDialog(confirmFor.map { IdentityHold.acceptConfirmTitle(name: name($0)) } ?? "",
                                isPresented: Binding(get: { confirmFor != nil }, set: { if !$0 { confirmFor = nil } }),
                                titleVisibility: .visible, presenting: confirmFor) { uid in
                Button(IdentityHold.acceptLabel) { Task { await decide(uid, accept: true) } }
                Button("Cancel", role: .cancel) {}
            } message: { uid in
                Text(IdentityHold.acceptConfirmMessage(name: name(uid)))
            }
            .sheet(item: Binding(get: { verifyFor.map(IdentifiedUser.init) }, set: { verifyFor = $0?.id })) { who in
                SafetyNumberView(peerName: name(who.id), peerUserId: who.id, onAccepted: { onDecided() })
            }
            .alert("Couldn't do that", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
                Button("OK", role: .cancel) {}
            } message: { Text(problem ?? "") }
    }

    private func decide(_ uid: String, accept: Bool) async {
        guard let client = app.client else { return }
        // The set the note was drawn for — never re-read here. If it changed since, the core
        // refuses, nothing is trusted, and the note is drawn again for what is listed now.
        guard let shown = frozen else { onDecided(); return }
        do {
            if accept {
                try await client.acceptIdentityChange(userId: uid, deviceId: "", shown: shown)
            } else {
                try await client.rejectIdentityChange(userId: uid, shown: shown)
            }
        } catch CoreError.IdentityChanged {
            problem = "Their devices changed again while you were deciding. Tap the note and decide again."
        } catch {
            problem = "Check your connection and try again."
        }
        await Outbox.flush(app)
        onDecided()
    }
}

private struct IdentifiedUser: Identifiable { let id: String }

extension View {
    /// The note's actions for a channel or group (`KeyHoldActions`).
    func keyHoldActions(userId: Binding<String?>, name: @escaping (String) -> String, shown: IdentityHold.Shown,
                        onDecided: @escaping () -> Void = {}) -> some View {
        modifier(KeyHoldActions(userId: userId, name: name, shown: shown, onDecided: onDecided))
    }
}

/// The note by a held member's name.
struct KeyHoldNote: View {
    let name: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Label(IdentityHold.channelNote(name: name), systemImage: "exclamationmark.shield")
                .font(.skCaption).foregroundStyle(.orange.opacity(0.9))
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("chat.keyHeldNote")
    }
}
