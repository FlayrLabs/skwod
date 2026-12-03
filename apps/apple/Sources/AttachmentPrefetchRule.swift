import Foundation

/// Which synced messages have their pictures fetched at sync time (`AttachmentPrefetch`): only
/// those sent within the decrypted-file cache's lifetime (a day). A catch-up that brings back
/// older history fetches nothing for it — those stay tap-to-load.
enum AttachmentPrefetchRule {
    static let window: TimeInterval = 24 * 60 * 60

    /// `createdAt`: unix seconds or milliseconds (either is read).
    static func recent(createdAt: Int64, now: Date = Date()) -> Bool {
        let seconds = createdAt > 100_000_000_000 ? TimeInterval(createdAt) / 1000 : TimeInterval(createdAt)
        let age = now.timeIntervalSince1970 - seconds
        return age < window && age > -window
    }
}

extension AttachmentPrefetchRule {
    /// What sync-time prefetch does with one synced message's picture.
    enum Action: Equatable {
        /// Not fetched at sync time (tap-to-load, or never).
        case skip
        /// Fetched, decrypted into the cache (`AttachmentService.localFile`).
        case fetch
        /// Fetched exactly as `fetch` would, and the bytes dropped as they arrive: never
        /// decrypted, never written to disk, never shown (build 54 review, M7). For someone this
        /// account blocked: skipping their pictures would tell the host, by what is NOT
        /// downloaded, whom this account blocks.
        case fetchAndDiscard
    }

    /// Whose messages have their pictures fetched at sync time: someone else's real chat — not
    /// this account's own, not a system row, not one this device could not decrypt, not a
    /// deleted one. Someone this account blocked is fetched under the same rule and discarded,
    /// so which pictures are downloaded does not depend on the block list.
    static func action(authorId: String?, me: String, isSystem: Bool, isUndecryptable: Bool, isDeleted: Bool,
                       blocked: (String?) -> Bool) -> Action {
        guard let authorId, !authorId.isEmpty, authorId != me, authorId != "__me__" else { return .skip }
        guard !isSystem, !isUndecryptable, !isDeleted else { return .skip }
        return blocked(authorId) ? .fetchAndDiscard : .fetch
    }

    /// Fetched AND kept (`action == .fetch`): never someone this account blocked.
    static func eligible(authorId: String?, me: String, isSystem: Bool, isUndecryptable: Bool, isDeleted: Bool,
                         blocked: (String?) -> Bool) -> Bool {
        action(authorId: authorId, me: me, isSystem: isSystem, isUndecryptable: isUndecryptable, isDeleted: isDeleted,
               blocked: blocked) == .fetch
    }
}

/// A counter bumped every time the decrypted-file cache is wiped (sign-out, erase, reset). A
/// download that started before a wipe sees a different generation when it finishes and does
/// not put its file in place — nothing decrypted outlives the wipe that was meant to remove it.
final class CacheGeneration: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0

    var current: Int { lock.withLock { value } }
    func bump() { lock.withLock { value += 1 } }
    func isCurrent(_ g: Int) -> Bool { lock.withLock { value == g } }

    /// Put a decrypted file at `dest` for generation `g` only (build 54 review, L8): checked
    /// before `put` and again after it. A wipe that lands between the first check and the move
    /// would otherwise leave the file in a cache that was just emptied. False, with whatever
    /// `put` wrote removed, when the generation is not (or no longer) `g`.
    func place(_ g: Int, at dest: URL, _ put: () throws -> Void) throws -> Bool {
        guard isCurrent(g) else { return false }
        try put()
        guard isCurrent(g) else {
            try? FileManager.default.removeItem(at: dest)
            return false
        }
        return true
    }
}
