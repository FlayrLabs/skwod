import Foundation

/// Puts a preview that was still loading when Send was pressed onto the sent message
/// (`LatePreviewRule`). Only on the sender's device, only for the link that was in the sent text,
/// and only while the message still exists and still shows that link. Lives outside any screen,
/// so switching conversations doesn't stop it; if the app quits first, the message simply stays
/// without a preview. One fetch, one retry of the edit at most; any failure ends it quietly.
@MainActor
enum LatePreviewSender {
    private static var armed: LatePreviewPending?

    /// The composer hands over the pending preview right before its send.
    static func arm(_ pending: LatePreviewPending?) { armed = pending }
    static func disarm() { armed = nil }

    /// A new message was queued (`Outbox.queue`): if the armed preview is for a link in its text,
    /// follow it to that message.
    static func queued(_ order: SendOrder, messageId: String, app: AppState?) {
        guard let pending = armed, order.editing == nil, let app else { return }
        let visible = MentionCodec.decode(LinkPreviewWire.separate(order.text).rest).visible
        guard LinkPreviewWire.linkTokens(in: visible).contains(pending.link) else { return }
        armed = nil
        Task { await follow(pending, order: order, messageId: messageId, app: app) }
    }

    private static func follow(_ pending: LatePreviewPending, order: SendOrder, messageId: String, app: AppState) async {
        guard let preview = await pending.task.value, LinkPreviewSetting.isOn() else { return }
        let scope: String
        switch order.place {
        case .channel(let id): scope = "channel:\(id)"
        case .direct(let id, _): scope = "dm:\(id)"
        }
        // The edit goes after the message itself has left (the outbox keeps order, but an edit of
        // a send that then fails would be an orphan). At most a minute.
        for _ in 0..<60 {
            guard let client = Outbox.client(of: order.workspaceId, app) else { return }
            let waiting = await client.pendingSends(scope: scope).contains { $0.messageId == messageId && $0.kind != "reaction" }
            if !waiting { break }
            try? await Task.sleep(for: .seconds(1))
        }
        for attempt in 0..<2 {
            // Read again each time: the person may have edited or deleted it meanwhile.
            guard let client = Outbox.client(of: order.workspaceId, app),
                  // Nothing of the person's own still queued for it (the send, an edit, a delete):
                  // an edit made over a pending one of theirs could undo it.
                  !(await client.pendingSends(scope: scope).contains { $0.messageId == messageId && $0.kind != "reaction" }),
                  let row = await client.history(scope: scope).first(where: { $0.messageId == messageId }),
                  !row.isDeleted, let current = row.content,
                  let text = LatePreviewRule.editedText(current: current, link: pending.link, preview: preview) else { return }
            let edit = SendOrder(workspaceId: order.workspaceId, place: order.place, text: text, replyTo: nil, editing: messageId)
            do {
                try await Outbox.queue(edit, through: client)
                Outbox.kick(app)
                return
            } catch {
                if attempt == 0 { try? await Task.sleep(for: .seconds(2)) }
            }
        }
    }
}
