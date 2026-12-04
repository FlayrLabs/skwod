import XCTest

/// Song search: explicit editions (the search endpoint hides them; the lookup brings them back),
/// the "E" flag on the wire, stable ids, and a sheet where only the latest query's answer shows.
final class MusicSearchTests: XCTestCase {

    // MARK: Fixtures (invented artists and songs, in the API's real shape)

    private static func song(_ id: Int, _ name: String, artistId: Int = 900, artist: String = "The Example Band",
                             album: String = "Example Album", explicitness: String, ms: Int = 180_000) -> String {
        """
        {"wrapperType":"track","kind":"song","artistId":\(artistId),"collectionId":\(id + 50_000),"trackId":\(id),
         "artistName":"\(artist)","collectionName":"\(album)","trackName":"\(name)","trackCensoredName":"\(name)",
         "trackViewUrl":"https://music.apple.com/us/album/x/\(id + 50_000)?i=\(id)&uo=4",
         "previewUrl":"https://audio-ssl.itunes.apple.com/itunes-assets/AudioPreview1/v4/aa/bb/\(id)/mzaf_\(id).plus.aac.p.m4a",
         "artworkUrl100":"https://is1-ssl.mzstatic.com/image/thumb/Music1/v4/aa/bb/\(id)/cover.jpg/100x100bb.jpg",
         "collectionExplicitness":"\(explicitness)","trackExplicitness":"\(explicitness)","trackTimeMillis":\(ms),
         "country":"USA","primaryGenreName":"Pop"}
        """
    }

    private static func response(_ rows: [String]) -> Data {
        Data("{\"resultCount\":\(rows.count),\"results\":[\(rows.joined(separator: ","))]}".utf8)
    }

    /// What `/search` answers today: the clean edition of "Loud Song", a song with no
    /// explicit edition, an artist row, a song with no id and a duplicate.
    private static let searchAnswer = response([
        song(101, "Loud Song", explicitness: "cleaned"),
        song(102, "Quiet Song", explicitness: "notExplicit"),
        #"{"wrapperType":"artist","artistType":"Artist","artistName":"The Example Band","artistId":900}"#,
        #"{"wrapperType":"track","kind":"song","trackName":"No Id","artistName":"Somebody","trackExplicitness":"notExplicit"}"#,
        song(102, "Quiet Song", explicitness: "notExplicit"),
    ])

    /// What `/lookup?id=900&entity=song` answers: both editions of "Loud Song" (and another
    /// explicit one on a live album), plus a song of the artist's the search did not match.
    private static let lookupAnswer = response([
        #"{"wrapperType":"artist","artistName":"The Example Band","artistId":900}"#,
        song(201, "Loud Song", album: "Example Album (Live)", explicitness: "explicit", ms: 240_000),
        song(202, "LOUD SONG", explicitness: "explicit", ms: 181_000),
        song(101, "Loud Song", explicitness: "cleaned"),
        song(203, "Other Song", explicitness: "explicit"),
    ])

    // MARK: Parsing

    func testExplicitFlagIsParsedFromTheITunesJSON() throws {
        let tracks = ITunesSearch.decode(Self.lookupAnswer)
        XCTAssertEqual(tracks.count, 4, "the artist row is not a song")
        let cards = tracks.compactMap(ITunesSearch.musicTrack)
        XCTAssertEqual(cards.first { $0.id == "202" }?.explicit, true)
        XCTAssertEqual(cards.first { $0.id == "101" }?.explicit, nil, "a clean edition carries no flag")
        XCTAssertFalse(cards.first { $0.id == "101" }!.isExplicit)
    }

    func testStableIdsAndNoDuplicatesOrIdlessRows() {
        let first = ITunesSearch.unique(ITunesSearch.decode(Self.searchAnswer).compactMap(ITunesSearch.musicTrack))
        let again = ITunesSearch.unique(ITunesSearch.decode(Self.searchAnswer).compactMap(ITunesSearch.musicTrack))
        XCTAssertEqual(first.map(\.id), ["101", "102"], "catalogue ids, no row without one, no duplicate")
        XCTAssertEqual(first.map(\.id), again.map(\.id), "the same answer gives the same ids every time")
    }

    func testMalformedRowDoesNotCostTheAnswer() {
        let data = Self.response([#"{"kind":"song","trackId":"not a number"}"#, Self.song(7, "Fine", explicitness: "notExplicit")])
        XCTAssertEqual(ITunesSearch.decode(data).compactMap(\.trackId), [7])
        XCTAssertTrue(ITunesSearch.decode(Data("not json".utf8)).isEmpty)
    }

    func testArtworkOnlyTheSizeInTheFileNameChanges() {
        XCTAssertEqual(ITunesSearch.artwork("https://is1-ssl.mzstatic.com/image/thumb/Music1/v4/100x100/a/cover.jpg/100x100bb.jpg")?.absoluteString,
                       "https://is1-ssl.mzstatic.com/image/thumb/Music1/v4/100x100/a/cover.jpg/200x200bb.jpg")
        let card = ITunesSearch.musicTrack(ITunesSearch.decode(Self.lookupAnswer)[1])!
        XCTAssertNotNil(card.hostArtworkURL, "the host still fetches the larger artwork")
        XCTAssertNotNil(card.hostPreviewURL, "and the explicit edition's preview")
    }

    func testSearchURLAsksForExplicitAndTrimsTheTerm() throws {
        XCTAssertNil(ITunesSearch.searchURL("   "))
        let url = try XCTUnwrap(ITunesSearch.searchURL("  loud song \n"))
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)!.queryItems!
        XCTAssertEqual(url.host, "itunes.apple.com")
        XCTAssertTrue(items.contains(URLQueryItem(name: "term", value: "loud song")))
        XCTAssertTrue(items.contains(URLQueryItem(name: "explicit", value: "Yes")))
        XCTAssertEqual(ITunesSearch.lookupURL(artistId: 900)?.query, "id=900&entity=song&limit=200")
    }

    // MARK: Both editions

    func testBothEditionsShowExplicitRightBeforeItsCleanTwin() {
        let merged = ITunesSearch.merge(ITunesSearch.decode(Self.searchAnswer), editions: ITunesSearch.decode(Self.lookupAnswer))
        let cards = ITunesSearch.unique(merged.compactMap(ITunesSearch.musicTrack))
        // 202 (same album) wins over 201 (live album); 203 matched nothing and is not added.
        XCTAssertEqual(cards.map(\.id), ["202", "101", "102"])
        XCTAssertEqual(cards.map(\.isExplicit), [true, false, false])
    }

    func testTwinOnTheSameAlbumOtherwiseClosestLength() {
        let clean = ITunesSearch.decode(Self.response([Self.song(1, "Song", album: "Single", explicitness: "cleaned", ms: 200_000)]))
        let editions = ITunesSearch.decode(Self.response([
            Self.song(2, "Song", album: "Album A", explicitness: "explicit", ms: 260_000),
            Self.song(3, "Song", album: "Album B", explicitness: "explicit", ms: 201_000),
            Self.song(4, "Song", artistId: 901, artist: "Someone Else", album: "Single", explicitness: "explicit", ms: 200_000),
        ]))
        XCTAssertEqual(ITunesSearch.merge(clean, editions: editions).compactMap(\.trackId), [3, 1],
                       "another artist's song of the same name is never a twin")
    }

    func testArtistsLookedUpAreThoseWithCleanedResultsMostFirst() {
        let base = ITunesSearch.decode(Self.response([
            Self.song(1, "A", artistId: 1, explicitness: "cleaned"),
            Self.song(2, "B", artistId: 2, explicitness: "cleaned"),
            Self.song(3, "C", artistId: 2, explicitness: "cleaned"),
            Self.song(4, "D", artistId: 3, explicitness: "notExplicit"),
            Self.song(5, "E", artistId: 4, explicitness: "cleaned"),
            Self.song(6, "F", artistId: 5, explicitness: "cleaned"),
        ]))
        XCTAssertEqual(ITunesSearch.artistsToLookUp(base), [2, 1, 4])
        XCTAssertTrue(ITunesSearch.artistsToLookUp(ITunesSearch.decode(Self.response([Self.song(1, "A", explicitness: "notExplicit")]))).isEmpty)
    }

    func testClientSearchesThenLooksUpTheExplicitEditions() async throws {
        let calls = Calls()
        let client = ITunesSearchClient(fetch: { url in
            await calls.add(url.path)
            return url.path == "/search" ? Self.searchAnswer : Self.lookupAnswer
        })
        let cards = try await client.search("loud song").tracks
        XCTAssertEqual(cards.map(\.id), ["202", "101", "102"])
        // The artist's songs are kept: the next keystroke asks Apple only for the search.
        _ = try await client.search("loud song live")
        let paths = await calls.all
        XCTAssertEqual(paths, ["/search", "/lookup", "/search"])
    }

    func testSlowLookupDoesNotHoldTheResultsBack() async throws {
        let client = ITunesSearchClient(fetch: { url in
            if url.path == "/lookup" { try await Task.sleep(for: .seconds(5)) }
            return url.path == "/search" ? Self.searchAnswer : Self.lookupAnswer
        }, lookupDeadline: .milliseconds(50))
        let start = ContinuousClock.now
        let answer = try await client.search("loud song")
        XCTAssertEqual(answer.tracks.map(\.id), ["101", "102"], "the clean results, on time")
        XCTAssertFalse(answer.complete, "and the sheet is told the explicit editions are still coming")
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(3))
    }

    func testFailedLookupIsAskedAgainNotRememberedAsNoSongs() async throws {
        let failNext = Flag()
        await failNext.set()
        let calls = Calls()
        let client = ITunesSearchClient(fetch: { url in
            await calls.add(url.path)
            if url.path == "/lookup", await failNext.take() { throw URLError(.timedOut) }
            return url.path == "/search" ? Self.searchAnswer : Self.lookupAnswer
        })
        let first = try await client.search("loud song")
        XCTAssertEqual(first.tracks.map(\.id), ["101", "102"])
        XCTAssertFalse(first.complete)
        let second = try await client.search("loud song")
        XCTAssertEqual(second.tracks.map(\.id), ["202", "101", "102"])
        XCTAssertTrue(second.complete)
        let paths = await calls.all
        XCTAssertEqual(paths, ["/search", "/lookup", "/search", "/lookup"])
    }

    func testFailedSearchThrowsInsteadOfLookingEmpty() async {
        let client = ITunesSearchClient(fetch: { _ in throw URLError(.notConnectedToInternet) })
        do { _ = try await client.search("x"); XCTFail("should throw") } catch {}
    }

    // MARK: The wire

    func testExplicitFlagOnTheWireIsOptionalAndBackwardsCompatible() throws {
        let clean = MusicTrack(id: "1", title: "Song", artist: "Band", artworkURL: nil, previewURL: nil, appleMusicURL: nil)
        let json = String(decoding: try JSONEncoder().encode(clean), as: UTF8.self)
        XCTAssertFalse(json.contains("explicit"), "a clean song's card is byte-for-byte what it was")

        var loud = clean; loud.explicit = true
        let loudJSON = try JSONEncoder().encode(loud)
        XCTAssertTrue(String(decoding: loudJSON, as: UTF8.self).contains("\"explicit\":true"))
        XCTAssertTrue(try JSONDecoder().decode(MusicTrack.self, from: loudJSON).isExplicit)

        // An older app's (or the Android app's) card: no key, read as before.
        let old = #"{"id":"1","title":"Song","artist":"Band","appleMusicURL":"https://music.apple.com/us/album/x/1"}"#
        let decoded = try JSONDecoder().decode(MusicTrack.self, from: Data(old.utf8))
        XCTAssertNil(decoded.explicit)
        XCTAssertFalse(decoded.isExplicit)
    }

    // MARK: The sheet's search

    @MainActor
    func testLatestQueryWinsEvenWhenAnOlderAnswerArrivesLast() async throws {
        let gate = Gate()
        let model = MusicSearchModel(debounce: .zero, sleep: { _ in }, search: { q in MusicSearchAnswer(try await gate.wait(q)) })
        model.termChanged("lo")
        try await waitFor { await gate.isWaiting("lo") }
        model.termChanged("loud")
        try await waitFor { await gate.isWaiting("loud") }

        await gate.answer("loud", [Self.card("2")])
        try await waitFor { await MainActor.run { model.phase == .results } }
        await gate.answer("lo", [Self.card("1")])   // the older query, late
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(model.results.map(\.id), ["2"])
        XCTAssertEqual(model.phase, .results)
    }

    @MainActor
    func testTypingSearchesOnceAfterThePause() async throws {
        let calls = Calls()
        let model = MusicSearchModel(debounce: .milliseconds(20), search: { q in await calls.add(q); return MusicSearchAnswer([Self.card(q)]) })
        for term in ["l", "lo", "lou", "loud"] { model.termChanged(term) }
        try await waitFor { await MainActor.run { model.phase == .results } }
        let queries = await calls.all
        XCTAssertEqual(queries, ["loud"])
        XCTAssertEqual(model.results.map(\.id), ["loud"])
    }

    @MainActor
    func testDebounceWaitsTheConfiguredPause() async throws {
        let slept = Calls()
        let model = MusicSearchModel(sleep: { d in await slept.add("\(d)") }, search: { _ in MusicSearchAnswer([]) })
        model.termChanged("x")
        try await waitFor { await MainActor.run { model.phase == .empty } }
        let pauses = await slept.all
        XCTAssertEqual(pauses, ["\(MusicSearchModel.defaultDebounce)"])
        XCTAssertEqual(MusicSearchModel.defaultDebounce, .milliseconds(300))
    }

    @MainActor
    func testEmptyFailedAndClearedStates() async throws {
        let fail = Flag()
        let model = MusicSearchModel(debounce: .zero, sleep: { _ in }, search: { q in
            if await fail.isSet { throw URLError(.notConnectedToInternet) }
            return MusicSearchAnswer(q == "none" ? [] : [Self.card("1"), Self.card("1")])
        })
        model.termChanged("  ")
        XCTAssertEqual(model.phase, .idle, "whitespace is nothing typed")

        model.termChanged("song")
        try await waitFor { await MainActor.run { model.phase == .results } }
        XCTAssertEqual(model.results.map(\.id), ["1"], "duplicate ids are dropped")

        model.termChanged("none")
        try await waitFor { await MainActor.run { model.phase == .empty } }
        XCTAssertTrue(model.results.isEmpty)

        await fail.set()
        model.submit("offline")
        try await waitFor { await MainActor.run { model.phase == .failed } }
        XCTAssertTrue(model.results.isEmpty, "a failure is not shown as songs, nor as \"no songs\"")

        model.clear()
        XCTAssertEqual(model.phase, .idle)
        XCTAssertTrue(model.results.isEmpty)
    }

    @MainActor
    func testPreviousResultsStayWhileTheNextQueryLoads() async throws {
        let gate = Gate()
        let model = MusicSearchModel(debounce: .zero, sleep: { _ in }, search: { q in MusicSearchAnswer(try await gate.wait(q)) })
        model.termChanged("a")
        try await waitFor { await gate.isWaiting("a") }
        await gate.answer("a", [Self.card("1")])
        try await waitFor { await MainActor.run { model.phase == .results } }

        model.termChanged("ab")
        try await waitFor { await gate.isWaiting("ab") }
        XCTAssertEqual(model.phase, .searching)
        XCTAssertEqual(model.results.map(\.id), ["1"], "no flash of an empty list")
        await gate.answer("ab", [Self.card("2")])
        try await waitFor { await MainActor.run { model.results.map(\.id) == ["2"] } }
    }

    @MainActor
    func testClosingTheSheetDropsAnAnswerInFlight() async throws {
        let gate = Gate()
        let model = MusicSearchModel(debounce: .zero, sleep: { _ in }, search: { q in MusicSearchAnswer(try await gate.wait(q)) })
        model.termChanged("a")
        try await waitFor { await gate.isWaiting("a") }
        model.stop()
        await gate.answer("a", [Self.card("1")])
        for _ in 0..<20 { await Task.yield() }
        XCTAssertTrue(model.results.isEmpty)
    }

    @MainActor
    func testSubmitAfterTheLiveSearchDoesNotSearchAgain() async throws {
        let calls = Calls()
        let model = MusicSearchModel(debounce: .zero, sleep: { _ in }, search: { q in await calls.add(q); return MusicSearchAnswer([Self.card("1")]) })
        model.termChanged("song")
        try await waitFor { await MainActor.run { model.phase == .results } }
        model.submit("song ")
        for _ in 0..<20 { await Task.yield() }
        let queries = await calls.all
        XCTAssertEqual(queries, ["song"])
    }

    @MainActor
    func testIncompleteAnswerIsRefreshedOnceAndReturnAsksAgain() async throws {
        let calls = Calls()
        let model = MusicSearchModel(debounce: .zero, refreshDelay: .milliseconds(10), sleep: { try await Task.sleep(for: $0) }, search: { q in
            await calls.add(q)
            let n = await calls.all.count
            // First answer: clean only, explicit still loading. Then the full answer.
            return n == 1 ? MusicSearchAnswer([Self.card("clean")], complete: false)
                          : MusicSearchAnswer([Self.card("explicit"), Self.card("clean")])
        })
        model.termChanged("song")
        try await waitFor { await MainActor.run { model.results.map(\.id) == ["explicit", "clean"] } }
        let afterRefresh = await calls.all
        XCTAssertEqual(afterRefresh, ["song", "song"], "one quiet refresh, no more")
        XCTAssertEqual(model.phase, .results)

        // Return on an incomplete answer asks again (here the refresh already completed it).
        model.submit("song")
        for _ in 0..<20 { await Task.yield() }
        let afterSubmit = await calls.all
        XCTAssertEqual(afterSubmit.count, 2, "a complete answer is not asked for again")
    }

    @MainActor
    func testReturnOnAnIncompleteAnswerSearchesAgain() async throws {
        let calls = Calls()
        let model = MusicSearchModel(debounce: .zero, refreshDelay: .seconds(60), sleep: { try await Task.sleep(for: $0) }, search: { q in
            await calls.add(q)
            return MusicSearchAnswer([Self.card("clean")], complete: false)
        })
        model.termChanged("song")
        try await waitFor { await MainActor.run { model.phase == .results } }
        model.submit("song")
        try await waitFor { await calls.all.count == 2 }
    }

    // MARK: Helpers

    private static func card(_ id: String) -> MusicTrack {
        MusicTrack(id: id, title: "Song \(id)", artist: "Band", artworkURL: nil, previewURL: nil, appleMusicURL: nil)
    }

    private func waitFor(_ condition: @escaping () async -> Bool, file: StaticString = #filePath, line: UInt = #line) async throws {
        for _ in 0..<500 {
            if await condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTFail("timed out", file: file, line: line)
    }
}

/// A search whose answers the test hands out, one query at a time, in any order.
private actor Gate {
    private var waiting: [String: CheckedContinuation<[MusicTrack], Error>] = [:]
    func wait(_ q: String) async throws -> [MusicTrack] {
        try await withCheckedThrowingContinuation { waiting[q] = $0 }
    }
    func isWaiting(_ q: String) -> Bool { waiting[q] != nil }
    func answer(_ q: String, _ tracks: [MusicTrack]) { waiting.removeValue(forKey: q)?.resume(returning: tracks) }
}

private actor Calls {
    private(set) var all: [String] = []
    func add(_ s: String) { all.append(s) }
}

private actor Flag {
    private(set) var isSet = false
    func set() { isSet = true }
    /// Was it set? Clears it.
    func take() -> Bool { defer { isSet = false }; return isSet }
}
