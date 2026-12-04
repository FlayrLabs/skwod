import SwiftUI

/// "See who reacted" (a message's menu, or a held reaction pill): All plus one tab per emoji,
/// each with its count, and under it the people — avatar, name, and the emoji on All. Built from
/// the message's pills, so it follows them live: a reaction taken away while it is open goes.
/// Names follow the contact book's rule (`name` / `badge`), this account is "You", blocked
/// people are left out (`ReactorRules.tabs`).
struct ReactorsSheet: View {
    let pills: [ReactionPill]
    let me: String?
    let name: (String) -> String
    let badge: (String) -> ContactTrust.Badge
    @State var selection: String?
    @ObservedObject private var blocks = BlockList.shared
    /// A person was tapped: their card.
    @State private var profileFor: String?

    init(pills: [ReactionPill], me: String?, initial: String? = nil,
         name: @escaping (String) -> String, badge: @escaping (String) -> ContactTrust.Badge) {
        self.pills = pills
        self.me = me
        self.name = name
        self.badge = badge
        _selection = State(initialValue: initial)
    }

    var body: some View {
        let tabs = ReactorRules.tabs(pills, me: me, blocked: blocks.ids, name: name)
        let shown = ReactorRules.selected(selection, in: tabs)
        VStack(alignment: .leading, spacing: 12) {
            if tabs.isEmpty {
                Text("No reactions").font(.skBody).foregroundStyle(.white.opacity(0.5))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(tabs) { tab in tabButton(tab, selected: tab.emoji == shown) }
                    }
                    .padding(.horizontal, 16)
                }
                .accessibilityIdentifier("reactors.tabs")
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(tabs.first(where: { $0.emoji == shown })?.people ?? []) { person in
                            row(person, showEmoji: shown == nil)
                        }
                    }
                    .padding(.horizontal, 8)
                }
            }
        }
        .padding(.top, 12)
        .navigationTitle("Reactions")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #else
        .frame(minWidth: 320, idealWidth: 360, minHeight: 300, idealHeight: 420)
        #endif
        .preferredColorScheme(.dark)
    }

    private func tabButton(_ tab: ReactorRules.Tab, selected: Bool) -> some View {
        Button { selection = tab.emoji } label: {
            HStack(spacing: 4) {
                Text(tab.emoji ?? "All").font(tab.emoji == nil ? .skCaption.weight(.semibold) : .skCaption)
                Text("\(tab.count)").font(.skMicro).foregroundStyle(.white.opacity(0.7))
            }
            .padding(.horizontal, 10).padding(.vertical, 5)
            // The reaction pill's look: highlighted like a pill of mine when selected.
            .background((selected ? Color.skAccent.opacity(0.28) : .white.opacity(0.08)), in: Capsule())
            .overlay(Capsule().strokeBorder(selected ? .skAccent.opacity(0.6) : .white.opacity(0.12), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(tab.emoji ?? "All"), \(tab.count)")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func row(_ person: ReactorRules.Person, showEmoji: Bool) -> some View {
        let label = ReactorRules.label(person, name: name)
        let trust = person.isMe ? .none : badge(person.userId)
        return Button { if !person.isMe { profileFor = person.userId } } label: {
            HStack(spacing: 10) {
                AvatarImage(key: AvatarStore.userKey(person.userId), name: label, size: 32)
                Text(label).font(.skName).foregroundStyle(.white).lineLimit(1)
                if trust != .none { TrustBadge(badge: trust, compact: true, surface: .other) }
                Spacer(minLength: 8)
                if showEmoji { Text(person.emoji).font(.skTitle3) }
            }
            .padding(.horizontal, 8).frame(minHeight: 44)
            .contentShape(Rectangle())
        }
        .buttonStyle(SkRowButtonStyle(cornerRadius: 10))
        .disabled(person.isMe)
        .accessibilityLabel(showEmoji ? "\(label), \(person.emoji)" : label)
        .popover(isPresented: Binding(get: { profileFor == person.userId }, set: { if !$0 { profileFor = nil } })) {
            MentionProfileCard(userId: person.userId, label: label, badge: trust)
        }
    }
}
