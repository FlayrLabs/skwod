import SwiftUI

// Next version: the small "new" marks, in the 0.54 language (DesignType.swift) — a bold name, a
// dot, a quiet count. Mentions keep their red "@ n" (`MentionBadgeView`).

/// Hands a row what is new in its conversation, and redraws it when that changes (new rows, a
/// read marker, a mention, a mute).
struct UnreadReader<Content: View>: View {
    let scope: String
    @ViewBuilder let content: (ConversationBadge) -> Content
    @ObservedObject private var unread = UnreadCenter.shared
    @ObservedObject private var mentions = MentionBadges.shared
    @ObservedObject private var mutes = MuteCenter.shared

    var body: some View { content(unread.badge(scope)) }
}

/// The same for a server: a dot when any of its channels has something new, and its mentions.
struct ServerUnreadReader<Content: View>: View {
    let channelIds: [String]
    @ViewBuilder let content: (_ dot: Bool, _ mentions: Int) -> Content
    @ObservedObject private var unread = UnreadCenter.shared
    @ObservedObject private var mentions = MentionBadges.shared
    @ObservedObject private var mutes = MuteCenter.shared

    var body: some View {
        let s = unread.server(channelIds: channelIds)
        content(s.dot, s.mentions)
    }
}

/// A small white dot: "something new here".
struct UnreadDot: View {
    var size: CGFloat = 7
    var body: some View {
        Circle().fill(.white.opacity(0.92)).frame(width: size, height: size)
            .accessibilityLabel("Unread")
    }
}

/// A quiet count of unread messages (direct messages, the DM total): accent capsule, dark digits.
struct UnreadCountBadge: View {
    let count: Int
    var body: some View {
        if let text = UnreadCount.label(count) {
            Text(text)
                .font(.system(size: 10, weight: .bold)).monospacedDigit()
                .foregroundStyle(.black.opacity(0.85))
                .padding(.horizontal, 5).padding(.vertical, 2)
                .frame(minWidth: 17)
                .background(Color.skAccent, in: Capsule())
                .accessibilityLabel("\(count) unread message\(count == 1 ? "" : "s")")
        }
    }
}

/// The trailing mark of a conversation row (`muteMenu`): its mentions, or — a direct or group
/// conversation that is not muted — how many messages are unread.
struct ConversationTrailingBadge: View {
    let scope: String
    var body: some View {
        UnreadReader(scope: scope) { b in
            if b.mentions > 0 {
                MentionBadgeView(count: b.mentions)
            } else if scope.hasPrefix("dm:"), !b.muted {
                UnreadCountBadge(count: b.unread)
            }
        }
    }
}

/// A server row's mark: its mentions, or a dot when something is new in it.
struct ServerUnreadMark: View {
    let channelIds: [String]
    var body: some View {
        ServerUnreadReader(channelIds: channelIds) { dot, mentions in
            if mentions > 0 { MentionBadgeView(count: mentions) } else if dot { UnreadDot() }
        }
    }
}

/// The rail's Home (direct messages) and Feed tiles: what waits behind them.
struct RailHomeBadge: View {
    @ObservedObject private var unread = UnreadCenter.shared
    @ObservedObject private var mentions = MentionBadges.shared
    @ObservedObject private var mutes = MuteCenter.shared
    var body: some View { UnreadCountBadge(count: unread.directTotal) }
}
