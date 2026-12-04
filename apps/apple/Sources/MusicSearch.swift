import Foundation
import Combine

// Song search for the "Add music" sheet: the public iTunes Search API (no account, no
// entitlement) and the sheet's search state. Foundation + Combine only, so `SkwodLogicTests`
// compile this file as it is; MusicKit stays in `Music.swift`.
//
// Why explicit songs need a second request (measured December 2026): Apple's search endpoint
// (`/search`) no longer returns ANY song whose `trackExplicitness` is "explicit", whatever the
// `explicit`, `country` or `lang` parameters say. Where a song has a clean edition, search
// returns only that ("cleaned"); a song with no clean edition is missing. The lookup endpoint
// (`/lookup`) is not filtered: an artist's songs come back with their explicit editions. So
// for the artists whose results came back "cleaned", the explicit editions are looked up and
// shown next to their clean twins. This app adds no filter of its own.

/// The iTunes Search API: URLs, parsing and the explicit-edition merge. Pure.
enum ITunesSearch {
    static let host = "itunes.apple.com"
    static let limit = 25
    static let maxTerm = 120
    /// Songs per artist asked of `/lookup` (its maximum).
    static let lookupLimit = 200
    /// Artists looked up per search: the ones with the most "cleaned" results.
    static let maxLookupArtists = 3
    /// Largest answer read: a search (~40 KB), an artist's 200 songs (~330 KB).
    static let maxBytes = 1024 * 1024

    struct Track: Decodable, Equatable, Sendable {
        var wrapperType: String?
        var kind: String?
        var trackId: Int?
        var artistId: Int?
        var trackName: String?
        var artistName: String?
        var collectionName: String?
        var artworkUrl100: String?
        var previewUrl: String?
        var trackViewUrl: String?
        /// "explicit", "cleaned" (the clean edition of an explicit song) or "notExplicit".
        var trackExplicitness: String?
        var trackTimeMillis: Int?

        var isExplicit: Bool { trackExplicitness == "explicit" }
        var isCleaned: Bool { trackExplicitness == "cleaned" }
    }

    private struct Response: Decodable { let results: [Lenient] }
    /// One malformed entry must not cost the whole answer.
    private struct Lenient: Decodable {
        let track: Track?
        init(from decoder: Decoder) throws { track = try? Track(from: decoder) }
    }

    static func searchURL(_ term: String) -> URL? {
        let q = String(term.trimmingCharacters(in: .whitespacesAndNewlines).prefix(maxTerm))
        guard !q.isEmpty else { return nil }
        var c = URLComponents()
        c.scheme = "https"; c.host = host; c.path = "/search"
        c.queryItems = [
            URLQueryItem(name: "term", value: q),
            URLQueryItem(name: "media", value: "music"),
            URLQueryItem(name: "entity", value: "song"),
            URLQueryItem(name: "limit", value: String(limit)),
            // The documented default, ignored by Apple today (see the top of this file). Asked
            // for anyway, so the day it is honoured again explicit songs come straight back.
            URLQueryItem(name: "explicit", value: "Yes"),
        ]
        return c.url
    }

    static func lookupURL(artistId: Int) -> URL? {
        guard artistId > 0 else { return nil }
        var c = URLComponents()
        c.scheme = "https"; c.host = host; c.path = "/lookup"
        c.queryItems = [
            URLQueryItem(name: "id", value: String(artistId)),
            URLQueryItem(name: "entity", value: "song"),
            URLQueryItem(name: "limit", value: String(lookupLimit)),
        ]
        return c.url
    }

    /// The songs in a `/search` or `/lookup` answer (an artist row, a malformed row: skipped).
    static func decode(_ data: Data) -> [Track] {
        guard data.count <= maxBytes, let r = try? JSONDecoder().decode(Response.self, from: data) else { return [] }
        return r.results.compactMap(\.track).filter { $0.kind == "song" }
    }

    /// The artists worth a lookup: those with "cleaned" results, most first, then by order.
    static func artistsToLookUp(_ base: [Track], max: Int = maxLookupArtists) -> [Int] {
        var count: [Int: Int] = [:], order: [Int] = []
        for t in base where t.isCleaned {
            guard let a = t.artistId, a > 0 else { continue }
            if count[a] == nil { order.append(a) }
            count[a, default: 0] += 1
        }
        let ranked = order.enumerated().sorted { l, r in
            let (cl, cr) = (count[l.element]!, count[r.element]!)
            return cl != cr ? cl > cr : l.offset < r.offset
        }
        return ranked.prefix(max).map(\.element)
    }

    /// Lowercased letters and digits only, accents folded: "HUMBLE." == "Humble".
    static func normalize(_ s: String?) -> String {
        (s ?? "").folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil)
            .unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) }
            .map(String.init).joined()
    }

    /// `base` with each "cleaned" song's explicit edition (from `editions`) placed right before it.
    /// The twin: same artist and title; of several, the same album first, then the closest
    /// length. Each explicit song is used once, and never when the search already returned it.
    static func merge(_ base: [Track], editions: [Track]) -> [Track] {
        var pool = editions.filter { $0.isExplicit && ($0.trackId ?? 0) > 0 }
        var seen = Set(base.compactMap(\.trackId))
        var out: [Track] = []
        for t in base {
            if t.isCleaned, let i = twinIndex(of: t, in: pool), let id = pool[i].trackId, !seen.contains(id) {
                out.append(pool[i])
                seen.insert(id)
                pool.remove(at: i)
            }
            out.append(t)
        }
        return out
    }

    private static func twinIndex(of clean: Track, in pool: [Track]) -> Int? {
        let title = normalize(clean.trackName), album = normalize(clean.collectionName)
        guard !title.isEmpty else { return nil }
        let candidates = pool.indices.filter { pool[$0].artistId == clean.artistId && normalize(pool[$0].trackName) == title }
        func distance(_ i: Int) -> Int {
            guard let a = pool[i].trackTimeMillis, let b = clean.trackTimeMillis else { return .max }
            return abs(a - b)
        }
        return candidates.min { l, r in
            let (sl, sr) = (normalize(pool[l].collectionName) == album, normalize(pool[r].collectionName) == album)
            if sl != sr { return sl }
            return distance(l) < distance(r)
        }
    }

    /// The API's 100×100 artwork as 200×200: only the size in the file name changes.
    static func artwork(_ s: String?) -> URL? {
        guard let s, var url = URL(string: s) else { return nil }
        let last = url.lastPathComponent
        if last.hasPrefix("100x100") {
            url.deleteLastPathComponent()
            url.appendPathComponent("200x200" + last.dropFirst("100x100".count))
        }
        return url
    }

    /// The card for one song. No catalogue id: not offered (a row's identity, the full-song
    /// lookup and the dedupe all hang on it, and every song the API returns has one).
    static func musicTrack(_ t: Track) -> MusicTrack? {
        guard let id = t.trackId, id > 0,
              let title = t.trackName?.trimmingCharacters(in: .whitespacesAndNewlines), !title.isEmpty,
              let artist = t.artistName?.trimmingCharacters(in: .whitespacesAndNewlines) else { return nil }
        return MusicTrack(
            id: String(id), title: title, artist: artist,
            artworkURL: artwork(t.artworkUrl100),
            previewURL: t.previewUrl.flatMap(URL.init(string:)),
            appleMusicURL: t.trackViewUrl.flatMap(URL.init(string:)),
            explicit: t.isExplicit ? true : nil
        )
    }

    /// The first of each id, in order: a list's rows must have unique, stable ids.
    static func unique(_ tracks: [MusicTrack]) -> [MusicTrack] {
        var seen = Set<String>()
        return tracks.filter { seen.insert($0.id).inserted }
    }
}

/// A search's songs. `complete` false: some explicit editions were still loading (or their
/// lookup failed) when the songs were shown, so the sheet asks once more a moment later.
struct MusicSearchAnswer: Equatable, Sendable {
    var tracks: [MusicTrack]
    var complete: Bool
    init(_ tracks: [MusicTrack], complete: Bool = true) { self.tracks = tracks; self.complete = complete }
}

/// Runs an iTunes search: the search, then the explicit editions of its "cleaned" songs. The
/// transport is a closure so the tests can answer from fixtures.
struct ITunesSearchClient: Sendable {
    var fetch: @Sendable (URL) async throws -> Data
    var editions: ArtistEditions
    /// How long the explicit lookup may hold the results back. Past it, the results show with
    /// what has arrived (`complete` false); the rest keeps loading into the cache, and the sheet asks again.
    var lookupDeadline: Duration = .milliseconds(2500)

    init(fetch: @escaping @Sendable (URL) async throws -> Data, editions: ArtistEditions? = nil, lookupDeadline: Duration = .milliseconds(2500)) {
        self.fetch = fetch
        self.editions = editions ?? ArtistEditions()
        self.lookupDeadline = lookupDeadline
    }

    func search(_ term: String) async throws -> MusicSearchAnswer {
        guard let url = ITunesSearch.searchURL(term) else { return MusicSearchAnswer([]) }
        let base = ITunesSearch.decode(try await fetch(url))
        try Task.checkCancellation()
        let artists = ITunesSearch.artistsToLookUp(base)
        var extra: [ITunesSearch.Track] = [], complete = true
        if !artists.isEmpty {
            (extra, complete) = await editions.explicitSongs(of: artists, fetch: fetch, deadline: lookupDeadline)
            try Task.checkCancellation()
        }
        let merged = ITunesSearch.merge(base, editions: extra)
        return MusicSearchAnswer(ITunesSearch.unique(merged.compactMap(ITunesSearch.musicTrack)), complete: complete)
    }

    /// No cookies, no cache on disk, no redirects, 10 s timeouts.
    static let live: ITunesSearchClient = {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 15
        let session = URLSession(configuration: config)
        return ITunesSearchClient(fetch: { url in
            guard url.scheme == "https", url.host == ITunesSearch.host else { throw URLError(.badURL) }
            var req = URLRequest(url: url)
            req.setValue("application/json", forHTTPHeaderField: "Accept")
            let (data, resp) = try await session.data(for: req, delegate: NoRedirects.shared)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else { throw URLError(.badServerResponse) }
            guard data.count <= ITunesSearch.maxBytes else { throw URLError(.dataLengthExceedsMaximum) }
            return data
        })
    }()
}

/// The explicit songs of each artist looked up this session, in memory (at most 32 artists).
/// A lookup in flight is shared, so typing on ("artist", "artist so", "artist song") asks once.
actor ArtistEditions {
    private var done: [Int: [ITunesSearch.Track]] = [:]
    private var order: [Int] = []
    private var inFlight: [Int: Task<[ITunesSearch.Track], Never>] = [:]
    private let capacity = 32

    /// The explicit songs of `artists`, as many as arrived within `deadline`. `complete`: every
    /// artist's lookup answered (none still loading, none failed).
    func explicitSongs(of artists: [Int], fetch: @escaping @Sendable (URL) async throws -> Data,
                       deadline: Duration) async -> (songs: [ITunesSearch.Track], complete: Bool) {
        let tasks = artists.map { task(for: $0, fetch: fetch) }
        _ = await Deadline.first(within: deadline) {
            for t in tasks { _ = await t.value }
            return true
        }
        return (artists.flatMap { done[$0] ?? [] }, artists.allSatisfy { done[$0] != nil })
    }

    private func task(for artist: Int, fetch: @escaping @Sendable (URL) async throws -> Data) -> Task<[ITunesSearch.Track], Never> {
        if let hit = done[artist] { return Task { hit } }
        if let running = inFlight[artist] { return running }
        let t = Task<[ITunesSearch.Track], Never> {
            guard let url = ITunesSearch.lookupURL(artistId: artist), let data = try? await fetch(url) else {
                // Not cached: the next search asks again (a timeout must not cost the artist
                // its explicit songs for the rest of the session).
                self.failed(artist)
                return []
            }
            let songs = ITunesSearch.decode(data).filter(\.isExplicit)
            self.store(artist, songs)
            return songs
        }
        inFlight[artist] = t
        return t
    }

    private func failed(_ artist: Int) { inFlight[artist] = nil }

    private func store(_ artist: Int, _ songs: [ITunesSearch.Track]) {
        inFlight[artist] = nil
        done[artist] = songs
        order.removeAll { $0 == artist }
        order.append(artist)
        while order.count > capacity { done[order.removeFirst()] = nil }
    }
}

/// `work`'s answer, or nil once `limit` has passed. Returns at the deadline even when `work`
/// does not notice cancellation (a `Task.value` it awaits), which a task group would wait for.
enum Deadline {
    static func first<T: Sendable>(within limit: Duration, _ work: @escaping @Sendable () async -> T) async -> T? {
        let once = Once()
        return await withCheckedContinuation { (cont: CheckedContinuation<T?, Never>) in
            let worker = Task {
                let value = await work()
                if once.claim() { cont.resume(returning: value) }
            }
            Task {
                try? await Task.sleep(for: limit)
                if once.claim() { worker.cancel(); cont.resume(returning: nil) }
            }
        }
    }

    private final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var claimed = false
        func claim() -> Bool { lock.withLock { defer { claimed = true }; return !claimed } }
    }
}

/// The "Add music" sheet's search: what is shown, and that only the latest query's answer is.
///
/// - Typing searches after a pause (`debounce`); every keystroke cancels the search before it.
/// - An answer is applied only if its query is still the latest (a generation number), so a slow
///   older search can never replace a newer one's results.
/// - While a new query loads, the previous results stay on screen (no flash of "No songs found").
/// - A failure says so; it is not shown as "no songs".
@MainActor
final class MusicSearchModel: ObservableObject {
    enum Phase: Equatable {
        /// Nothing typed.
        case idle
        /// A search is on its way (results, if any, are the previous query's).
        case searching
        case results
        case empty
        case failed
    }

    typealias Search = @Sendable (String) async throws -> MusicSearchAnswer
    typealias Sleep = @Sendable (Duration) async throws -> Void

    @Published private(set) var results: [MusicTrack] = []
    @Published private(set) var phase: Phase = .idle

    nonisolated static let defaultDebounce: Duration = .milliseconds(300)
    nonisolated static let defaultRefreshDelay: Duration = .seconds(3)
    /// Offline, or Apple refusing for a while (its search allows about 20 requests a minute).
    static let failureText = "Couldn't search right now. Check your connection, or try again in a moment."

    private let search: Search
    private let sleep: Sleep
    private let debounce: Duration
    private let refreshDelay: Duration
    private var task: Task<Void, Never>?
    private var generation = 0
    /// The query whose answer is on screen.
    private var shownQuery: String?

    init(debounce: Duration = MusicSearchModel.defaultDebounce,
         refreshDelay: Duration = MusicSearchModel.defaultRefreshDelay,
         sleep: @escaping Sleep = { try await Task.sleep(for: $0) },
         search: @escaping Search) {
        self.debounce = debounce
        self.refreshDelay = refreshDelay
        self.sleep = sleep
        self.search = search
    }

    nonisolated static func query(_ term: String) -> String {
        String(term.trimmingCharacters(in: .whitespacesAndNewlines).prefix(ITunesSearch.maxTerm))
    }

    /// The field changed: search after the pause.
    func termChanged(_ term: String) { start(term, debounced: true) }

    /// Return pressed: search now, unless this query's answer is already shown.
    func submit(_ term: String) {
        let q = Self.query(term)
        if q == shownQuery, phase == .results || phase == .empty { return }
        start(term, debounced: false)
    }

    /// The field was cleared.
    func clear() { start("", debounced: false) }

    /// The sheet closed: nothing more arrives.
    func stop() {
        generation += 1
        task?.cancel()
        task = nil
    }

    private func start(_ term: String, debounced: Bool) {
        generation += 1
        let gen = generation
        task?.cancel()
        let q = Self.query(term)
        guard !q.isEmpty else {
            task = nil
            results = []
            shownQuery = nil
            phase = .idle
            return
        }
        // Retyping the query that is already on screen: nothing to do.
        if q == shownQuery, phase == .results || phase == .empty { task = nil; return }
        let (search, sleep, debounce) = (self.search, self.sleep, self.debounce)
        task = Task { [weak self] in
            if debounced {
                do { try await sleep(debounce) } catch { return }
            }
            guard let self, gen == self.generation else { return }
            self.phase = .searching
            let outcome: Result<MusicSearchAnswer, Error>
            do { outcome = .success(try await search(q)) } catch { outcome = .failure(error) }
            // A newer query (or the sheet closing) took over while this one was out.
            guard gen == self.generation, !Task.isCancelled else { return }
            switch outcome {
            case .success(let answer):
                self.show(answer, for: q)
                guard !answer.complete else { return }
                // Some explicit editions were still loading: ask once more, quietly, once
                // they have had time to arrive (the cache answers then). The songs shown stay
                // until then, and stay if that fails.
                do { try await sleep(self.refreshDelay) } catch { return }
                guard gen == self.generation, let again = try? await search(q),
                      gen == self.generation, !Task.isCancelled else { return }
                self.show(again, for: q)
            case .failure:
                self.results = []
                self.shownQuery = nil
                self.phase = .failed
            }
        }
    }

    private func show(_ answer: MusicSearchAnswer, for q: String) {
        results = ITunesSearch.unique(answer.tracks)
        // An incomplete answer is not "this query's answer": Return or retyping asks again.
        shownQuery = answer.complete ? q : nil
        phase = results.isEmpty ? .empty : .results
    }
}
