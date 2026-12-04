import SwiftUI

/// How this account sees text in conversations: a size step, a font family and the letter
/// spacing (Profile → Appearance). Only what this person sees: nothing is sent, nobody else's
/// screen changes. Kept per account (the skwod's workspace record and the user in it) on this
/// device. The standard look is exactly the app's own type (`DesignType`).
struct TextLook: Equatable, Codable {
    enum Family: String, Codable, CaseIterable {
        case system, rounded, serif, monospaced

        var label: String {
            switch self {
            case .system: return "System"
            case .rounded: return "Rounded"
            case .serif: return "Serif"
            case .monospaced: return "Monospaced"
            }
        }

        /// nil for the system font: no design is set, so the type is the app's own.
        var design: Font.Design? {
            switch self {
            case .system: return nil
            case .rounded: return .rounded
            case .serif: return .serif
            case .monospaced: return .monospaced
            }
        }
    }

    enum Spacing: String, Codable, CaseIterable {
        case tight, normal, wide

        var label: String {
            switch self {
            case .tight: return "Tight"
            case .normal: return "Normal"
            case .wide: return "Wide"
            }
        }

        /// Points between letters (0: the font's own).
        var tracking: CGFloat {
            switch self {
            case .tight: return -0.4
            case .normal: return 0
            case .wide: return 0.8
            }
        }
    }

    /// Steps from the system's text size: on iPhone and iPad each is one Dynamic Type size, on
    /// top of the one chosen in the system's settings (and of a pinch in a conversation); on the
    /// Mac, whose type is fixed, one step of `macScales`.
    var size: Int = 0
    var family: Family = .system
    var spacing: Spacing = .normal

    static let standard = TextLook()
    static let sizes = -2...4

    init(size: Int = 0, family: Family = .system, spacing: Spacing = .normal) {
        self.size = TextLook.clampSize(size)
        self.family = family
        self.spacing = spacing
    }

    /// Anything stored that this version doesn't know (a family from a later version, a size
    /// out of range) falls back to the standard for that part only.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        size = TextLook.clampSize((try? c.decode(Int.self, forKey: .size)) ?? 0)
        family = (try? c.decode(String.self, forKey: .family)).flatMap(Family.init(rawValue:)) ?? .system
        spacing = (try? c.decode(String.self, forKey: .spacing)).flatMap(Spacing.init(rawValue:)) ?? .normal
    }

    var isStandard: Bool { self == .standard }

    static func clampSize(_ s: Int) -> Int { min(max(s, sizes.lowerBound), sizes.upperBound) }

    /// The Mac's scale for each step of `sizes` (1 at 0).
    static let macScales: [CGFloat] = [0.86, 0.93, 1, 1.1, 1.2, 1.32, 1.45]
    var macScale: CGFloat { TextLook.macScales[TextLook.clampSize(size) - TextLook.sizes.lowerBound] }

    /// The Dynamic Type size index (`ChatTextZoom.sizes`) `index` moves to with this look's size.
    func shifted(_ index: Int) -> Int { ChatTextZoom.clampIndex(index + size) }

    func shifted(_ dynamic: DynamicTypeSize) -> DynamicTypeSize {
        size == 0 ? dynamic : ChatTextZoom.sizes[shifted(ChatTextZoom.index(of: dynamic))]
    }

    // MARK: Kept per account

    /// `WorkspaceItems.textLookPrefix` + workspace id → [user id: look], so a wipe of the skwod
    /// takes it along and two accounts never read each other's.
    static func key(workspaceId: String) -> String { WorkspaceItems.textLookPrefix + workspaceId }

    static func load(workspaceId: String?, userId: String?, from defaults: UserDefaults = .standard) -> TextLook {
        guard let workspaceId, !workspaceId.isEmpty, let userId, !userId.isEmpty,
              let all = defaults.dictionary(forKey: key(workspaceId: workspaceId)),
              let data = all[userId] as? Data,
              let look = try? JSONDecoder().decode(TextLook.self, from: data) else { return .standard }
        return look
    }

    /// The standard look is stored as nothing.
    static func save(_ look: TextLook, workspaceId: String?, userId: String?, to defaults: UserDefaults = .standard) {
        guard let workspaceId, !workspaceId.isEmpty, let userId, !userId.isEmpty else { return }
        let k = key(workspaceId: workspaceId)
        var all = defaults.dictionary(forKey: k) ?? [:]
        all[userId] = look.isStandard ? nil : (try? JSONEncoder().encode(look))
        if all.isEmpty { defaults.removeObject(forKey: k) } else { defaults.set(all, forKey: k) }
    }
}
