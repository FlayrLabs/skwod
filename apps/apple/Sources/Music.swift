import SwiftUI
import MusicKit
import AVFoundation

/// Apple Music search. MusicKit's catalogue search when the app is already authorized (each
/// song carries its `contentRating`, `.explicit` or `.clean`; whatever MusicKit itself leaves
/// out, this app adds no filter); otherwise, or when it fails, the public iTunes Search API
/// (`ITunesSearchClient`, which also brings back the explicit editions that endpoint hides).
/// The sheet's state lives in `MusicSearchModel`, one per open sheet.
@MainActor
final class MusicService: ObservableObject {
    static let shared = MusicService()
    @Published var authorized = MusicAuthorization.currentStatus == .authorized
    @Published var denied = MusicAuthorization.currentStatus == .denied

    /// Ask for Apple Music access (no-op if already decided).
    func ensureAuthorized() async {
        guard MusicAuthorization.currentStatus == .notDetermined else {
            authorized = MusicAuthorization.currentStatus == .authorized
            denied = MusicAuthorization.currentStatus == .denied
            return
        }
        let status = await MusicAuthorization.request()
        authorized = status == .authorized
        denied = status == .denied
    }

    /// How long MusicKit may take before the iTunes API is asked instead (ad-hoc-signed dev
    /// builds can stall in it rather than fail).
    nonisolated static let musicKitDeadline: Duration = .seconds(4)

    /// Songs matching `term`. Never gated on an authorization prompt: MusicKit only when ALREADY
    /// authorized AND it answers (team-signed build, App ID registered); otherwise the public
    /// iTunes Search API, which needs no account or entitlement. Throws when the search could
    /// not be made, so the sheet can say so instead of "No songs found".
    nonisolated static func search(_ term: String) async throws -> MusicSearchAnswer {
        let q = MusicSearchModel.query(term)
        guard !q.isEmpty else { return MusicSearchAnswer([]) }
        if MusicAuthorization.currentStatus == .authorized,
           let hits = await Deadline.first(within: musicKitDeadline, { try? await musicKitSearch(q) }) ?? nil,
           !hits.isEmpty {
            return MusicSearchAnswer(hits)
        }
        try Task.checkCancellation()
        return try await ITunesSearchClient.live.search(q)
    }

    private nonisolated static func musicKitSearch(_ q: String) async throws -> [MusicTrack] {
        var req = MusicCatalogSearchRequest(term: q, types: [Song.self])
        req.limit = 25
        let resp = try await req.response()
        return ITunesSearch.unique(resp.songs.map { s in
            MusicTrack(
                id: s.id.rawValue,
                title: s.title,
                artist: s.artistName,
                artworkURL: s.artwork?.url(width: 200, height: 200),
                previewURL: s.previewAssets?.first?.url,
                appleMusicURL: s.url,
                explicit: s.contentRating == .explicit ? true : nil
            )
        })
    }
}

/// The previews the host handed over this session, kept in memory (`PreviewAudioCache`): a
/// story or post opened again plays at once, without asking the host again (build 55).
enum MusicPreviewAudio {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var cache = PreviewAudioCache()

    static func data(_ url: URL, store: BlobStore) async throws -> Data {
        if let hit = lock.withLock({ cache.get(url) }) { return hit }
        let data = try await store.musicPreview(url)
        lock.withLock { cache.put(url, data) }
        return data
    }

    /// Sign-out, erase: nothing of the session stays.
    static func clear() { lock.withLock { cache.removeAll() } }
}

/// Plays a song card's ~30-second preview (chat, feed posts). One shared player, so only a
/// single song sounds at a time and any card can reflect what's playing.
///
/// Like a story's song (`StoryClipPlayer`), the audio is NEVER fetched from Apple by this
/// device — that would show Apple the address of whoever looks at a friend's card. The viewer's
/// own Skwod host fetches it (`BlobStore.musicPreview`); what plays is that answer, from a
/// temporary file.
///
/// The one exception is the viewer's own choice: with "Play full songs with my Apple Music
/// account" on (off by default), an authorised subscriber gets the whole track through
/// MusicKit — the device talking to Apple under the user's Apple ID, which is exactly what the
/// setting says. Access is asked for when the setting is turned on, never here.
@MainActor
final class MusicPreviewPlayer: ObservableObject {
    static let shared = MusicPreviewPlayer()
    @Published var playingID: String?
    /// The host is being asked for this card's audio.
    @Published private(set) var loadingID: String?
    /// The card whose song could not be played, and why (until another is tapped).
    @Published private(set) var failed: (id: String, why: String)?

    /// The song sounding now is the whole track (Apple Music), not the preview.
    @Published private(set) var playingFull = false

    private var previewPlayer: AVPlayer?
    private var endObserver: NSObjectProtocol?
    private var statusObserver: NSKeyValueObservation?
    private var boundaryObserver: Any?
    private var startedItem: AVPlayerItem?
    private var holdsSession = false
    /// This player, as a watcher for volume presses while a card plays (`SongSound`).
    private let watchToken = UUID()
    private var inCall: () -> Bool = { false }
    private var file: URL?
    private var usingFullPlayer = false

    /// The whole track, if the viewer chose that and Apple Music will play it for them.
    /// Never prompts: the permission is asked for where the setting is switched on.
    private func playFullIfChosen(_ track: MusicTrack) async -> Bool {
        let on = UserDefaults.standard.bool(forKey: StoryMusicPolicy.fullSongsKey)
        let authorized = MusicAuthorization.currentStatus == .authorized
        // Asked only when both hold, so nothing reaches Apple for a viewer who did not opt in.
        let canPlay = on && authorized ? ((try? await MusicSubscription.current)?.canPlayCatalogContent ?? false) : false
        guard StoryMusicPolicy.cardPlayback(fullSongsOn: on, authorized: authorized, canPlayCatalog: canPlay) == .fullTrack else { return false }
        do {
            let request = MusicCatalogResourceRequest<Song>(matching: \.id, equalTo: MusicItemID(track.id))
            guard let song = try await request.response().items.first, loadingID == track.id else { return false }
            let player = ApplicationMusicPlayer.shared
            player.queue = [song]
            try await player.play()
            guard loadingID == track.id else { player.pause(); return true }
            usingFullPlayer = true
            playingFull = true
            loadingID = nil
            playingID = track.id
            return true
        } catch {
            return false   // region, unavailable, a dev build without the entitlement: the preview
        }
    }

    /// `clip`: a post's chosen part — that part plays once (build 55); nil = the preview from its start.
    func toggle(_ track: MusicTrack, clip: MusicClip? = nil, app: AppState) {
        if playingID == track.id || loadingID == track.id { stop(); return }
        stop()
        StoryClipPlayer.shared.stop()
        failed = nil
        // The call owns the audio session, as for a story's song (`StoryClipPlayer.start`): with
        // the call minimized the feed is reachable during one, and a card must never take it.
        if app.activeCall != nil { failed = (track.id, "Songs don't play during a call"); return }
        loadingID = track.id
        inCall = { [weak app] in app?.activeCall != nil }
        Task { [weak self] in
            guard let self else { return }
            // A post's chosen part is a part of the preview: the preview plays it.
            if clip == nil, await self.playFullIfChosen(track) { return }
            guard self.loadingID == track.id else { return }
            guard let url = track.hostPreviewURL, let store = BlobStore(app: app) else {
                self.loadingID = nil
                self.failed = (track.id, "No preview to play")
                return
            }
            let result: Result<Data, Error>
            do { result = .success(try await MusicPreviewAudio.data(url, store: store)) } catch { result = .failure(error) }
            // Another card was tapped (or this one again) while the host answered: drop it.
            guard self.loadingID == track.id else { return }
            self.loadingID = nil
            switch result {
            case .success(let data):
                let dir = FileManager.default.temporaryDirectory.appendingPathComponent("skwod-card-music", isDirectory: true)
                try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let file = dir.appendingPathComponent(UUID().uuidString + ".m4a")
                guard (try? data.write(to: file, options: .atomic)) != nil else { self.failed = (track.id, "Couldn't load the song"); return }
                self.file = file
                self.play(file, id: track.id, clip: clip)
            case .failure(BlobStore.MusicPreviewError.hostTooOld):
                self.failed = (track.id, "This Skwod's host needs an update to play songs")
            case .failure:
                self.failed = (track.id, "Couldn't load the song")
            }
        }
    }

    private func play(_ url: URL, id: String, clip: MusicClip?) {
        let item = AVPlayerItem(url: url)
        let p = AVPlayer(playerItem: item)
        previewPlayer = p
        playingID = id
        SongSound.shared.beginWatching(watchToken, inCall: inCall)
        takeAudio()
        endObserver = NotificationCenter.default.addObserver(
            forName: .AVPlayerItemDidPlayToEndTime, object: item, queue: .main
        ) { [weak self] _ in MainActor.assumeIsolated { self?.stop() } }
        // An item that cannot play used to leave the card showing "pause" in silence.
        statusObserver = item.observe(\.status, options: [.initial, .new]) { [weak self] item, _ in
            let status = item.status, seconds = item.duration.seconds
            Task { @MainActor in self?.itemChanged(status, seconds: seconds, id: id, clip: clip, player: p) }
        }
    }

    private func itemChanged(_ status: AVPlayerItem.Status, seconds: Double, id: String, clip: MusicClip?, player p: AVPlayer) {
        guard previewPlayer === p else { return }
        switch CardPlayback.after(itemFailed: status == .failed, current: .playing) {
        case .failed(let why):
            stop()
            failed = (id, why)
            return
        default: break
        }
        guard status == .readyToPlay, startedItem !== p.currentItem else { return }
        startedItem = p.currentItem
        let previewMs = seconds.isFinite && seconds > 0 ? Int(seconds * 1000) : nil
        let span = CardPlayback.span(clip: clip, previewMs: previewMs)
        if let end = span.endMs {
            boundaryObserver = p.addBoundaryTimeObserver(forTimes: [NSValue(time: CMTime(value: CMTimeValue(end), timescale: 1000))], queue: .main) { [weak self] in
                MainActor.assumeIsolated { self?.stop() }
            }
        }
        p.seek(to: CMTime(value: CMTimeValue(span.startMs), timescale: 1000), toleranceBefore: .zero, toleranceAfter: .zero) { _ in
            Task { @MainActor in if self.previewPlayer === p { p.play() } }
        }
    }

    /// iPhone: like a story's song, the ring/silent switch is respected (other audio pauses)
    /// until a volume press while the card plays turns the sound on (`SongSound`). The session
    /// is given back after, as it was.
    private func takeAudio() {
        guard !holdsSession else { return }
        holdsSession = true
        SongSound.shared.setAudible(true, player: "card")
    }

    private func releaseAudio() {
        guard holdsSession else { return }
        holdsSession = false
        SongSound.shared.setAudible(false, player: "card")
        SongSound.shared.endWatching(watchToken)
    }

    func stop() {
        if let boundaryObserver, let previewPlayer { previewPlayer.removeTimeObserver(boundaryObserver) }
        boundaryObserver = nil
        startedItem = nil
        statusObserver?.invalidate(); statusObserver = nil
        previewPlayer?.pause()
        previewPlayer = nil
        releaseAudio()
        if let file { try? FileManager.default.removeItem(at: file) }
        file = nil
        if usingFullPlayer {
            ApplicationMusicPlayer.shared.pause()
            usingFullPlayer = false
        }
        playingFull = false
        loadingID = nil
        playingID = nil
        if let o = endObserver { NotificationCenter.default.removeObserver(o); endObserver = nil }
    }
}

/// A song's artwork, fetched for this device by its Skwod host (`BlobStore.musicArtwork`) —
/// never from Apple directly, which is what `AsyncImage(url:)` would do the moment a friend's
/// card scrolled into view. `load` false: nothing is fetched at all (the placeholder shows).
struct HostArtwork: View {
    let track: MusicTrack
    var load = true
    @EnvironmentObject private var app: AppState
    @State private var image: Image?

    private static let cache = NSCache<NSURL, NSData>()

    var body: some View {
        ZStack {
            if let image { image.resizable().scaledToFill() }
            else { Image(systemName: "music.note").foregroundStyle(.white.opacity(0.5)) }
        }
        .task(id: "\(track.id)|\(load)") {
            guard load, image == nil, let url = track.hostArtworkURL else { return }
            if let hit = Self.cache.object(forKey: url as NSURL) { image = Image(data: hit as Data); return }
            guard let store = BlobStore(app: app), let data = try? await store.musicArtwork(url), let decoded = Image(data: data) else { return }
            Self.cache.setObject(data as NSData, forKey: url as NSURL)
            image = decoded
        }
    }
}

// MARK: - Views

/// A compact "now attached" music card shown inside a post or story: artwork, title, artist, a
/// play/pause preview button, and a deep-link to Apple Music.
struct MusicCard: View {
    let track: MusicTrack
    /// A post's chosen part of the song (build 55): the card plays that part.
    var clip: MusicClip? = nil
    @ObservedObject private var player = MusicPreviewPlayer.shared
    @Environment(\.openURL) private var openURL
    @EnvironmentObject private var app: AppState
    /// "Play story music only when I tap" covers song cards too: with it on, not even the
    /// artwork is fetched until this card's play button is tapped.
    @AppStorage(StoryMusicPolicy.tapToPlayKey) private var tapToPlay = false
    @State private var tapped = false

    private var isPlaying: Bool { player.playingID == track.id }

    var body: some View {
        HStack(spacing: 12) {
            artwork
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(track.title).font(.skSubhead.weight(.semibold)).foregroundStyle(.white).lineLimit(1)
                    if track.isExplicit { ExplicitBadge() }
                }
                Text(track.artist).font(.skCaption).foregroundStyle(.white.opacity(0.6)).lineLimit(1)
                if let failed = player.failed, failed.id == track.id {
                    Text(failed.why).font(.skMicro).foregroundStyle(.orange.opacity(0.9)).lineLimit(1)
                } else {
                    Label("Apple Music", systemImage: "applelogo").font(.skMicro).foregroundStyle(.white.opacity(0.4))
                }
            }
            Spacer(minLength: 0)
            // The 30 s preview, fetched through this Skwod's host on tap. The whole song is in
            // Apple Music, one explicit tap away.
            HStack(spacing: 8) {
                if let url = track.safeAppleMusicURL {
                    Button { openURL(url) } label: {
                        Image(systemName: "arrow.up.forward.circle").font(.system(size: 22)).foregroundStyle(.white.opacity(0.5))
                    }.buttonStyle(.plain)
                }
                if player.loadingID == track.id {
                    ProgressView().controlSize(.small).tint(.skAccent).frame(width: 34, height: 34)
                } else {
                    Button { tapped = true; player.toggle(track, clip: clip, app: app) } label: {
                        Image(systemName: isPlaying ? "pause.circle.fill" : "play.circle.fill")
                            .font(.system(size: 34)).foregroundStyle(.skAccent)
                    }.buttonStyle(.plain)
                }
            }
        }
        .padding(10)
        .background(.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(.skAccent.opacity(0.25), lineWidth: 1))
    }

    @ViewBuilder private var artwork: some View {
        RoundedRectangle(cornerRadius: 8, style: .continuous)
            .fill(.white.opacity(0.08))
            .frame(width: 48, height: 48)
            .overlay { HostArtwork(track: track, load: StoryMusicPolicy.cardLoadsArtwork(tapToPlay: tapToPlay, tapped: tapped)) }
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
    }
}

/// The Apple Music search sheet: type a song, tap to attach. Each open sheet has its own search
/// (`MusicSearchModel`): nothing from the last time shows, and closing it stops the search.
struct MusicSearchSheet: View {
    @Environment(\.dismiss) private var dismiss
    @StateObject private var svc = MusicService.shared
    @StateObject private var search = MusicSearchModel(search: { try await MusicService.search($0) })
    @State private var term = ""
    var onPick: (MusicTrack) -> Void

    var body: some View {
        NavigationStack {
            ZStack {
                SkwodBackground()
                VStack(spacing: 12) {
                    searchField
                    content
                }
                .padding(.horizontal, 16).padding(.top, 8)
            }
            .navigationTitle("Add music")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 560)   // macOS sheets size to content; give results room
        #endif
        .task { await svc.ensureAuthorized() }
        .onDisappear { search.stop() }
    }

    /// Results stay on screen while the next query loads; the spinner takes their place only
    /// when there is nothing to show yet.
    @ViewBuilder private var content: some View {
        if !search.results.isEmpty {
            List(search.results) { t in
                Button { search.stop(); onPick(t); dismiss() } label: { MusicRow(track: t).padding(.horizontal, 6) }
                    .buttonStyle(.skRow)
                    .listRowBackground(Color.clear)
                    .listRowSeparatorTint(.white.opacity(0.08))
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
        } else {
            switch search.phase {
            case .searching:
                ProgressView().tint(.skAccent).padding(.top, 24)
                Spacer()
            case .empty: prompt("No songs found.")
            case .failed: prompt(MusicSearchModel.failureText)
            case .idle, .results: prompt("Search Apple Music to add a song.")
            }
        }
    }

    private var searchField: some View {
        HStack(spacing: 10) {
            Image(systemName: "magnifyingglass").foregroundStyle(.white.opacity(0.5))
            TextField("Songs, artists…", text: $term)
                .textFieldStyle(.plain).foregroundStyle(.white)
                .submitLabel(.search)
                #if os(iOS)
                .autocorrectionDisabled()
                #endif
                .onSubmit { search.submit(term) }
                .onChange(of: term) { _, new in search.termChanged(new) }
            // A new query on its way while the last one's songs are still shown.
            if search.phase == .searching && !search.results.isEmpty {
                ProgressView().controlSize(.small).tint(.skAccent)
            }
            if !term.isEmpty {
                Button { term = ""; search.clear() } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(.white.opacity(0.4)) }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Clear search")
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 11)
        .background(.white.opacity(0.06), in: Capsule())
    }

    private func prompt(_ text: String) -> some View {
        VStack {
            Spacer()
            Image(systemName: "music.note.list").font(.system(size: 44)).foregroundStyle(.white.opacity(0.25))
            Text(text).font(.skSubhead).foregroundStyle(.white.opacity(0.5)).multilineTextAlignment(.center).padding(.top, 8)
            Spacer()
        }
    }
}

/// The "E" beside an explicit song: the usual music-app marker, in the app's own type and
/// neutral palette.
struct ExplicitBadge: View {
    var body: some View {
        Text(verbatim: "E")
            .font(.skMicro.weight(.bold))
            .foregroundStyle(.black.opacity(0.85))
            .frame(minWidth: 14, minHeight: 14)
            .background(.white.opacity(0.6), in: RoundedRectangle(cornerRadius: 3, style: .continuous))
            .fixedSize()
            .accessibilityLabel("Explicit")
    }
}

/// One search result row.
private struct MusicRow: View {
    let track: MusicTrack
    var body: some View {
        HStack(spacing: 12) {
            RoundedRectangle(cornerRadius: 6, style: .continuous).fill(.white.opacity(0.08))
                .frame(width: 44, height: 44)
                .overlay {
                    if let url = track.artworkURL {
                        AsyncImage(url: url) { img in img.resizable().scaledToFill() } placeholder: {
                            Image(systemName: "music.note").foregroundStyle(.white.opacity(0.4))
                        }
                    } else {
                        Image(systemName: "music.note").foregroundStyle(.white.opacity(0.4))
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(track.title).foregroundStyle(.white).lineLimit(1)
                    if track.isExplicit { ExplicitBadge() }
                }
                Text(track.artist).font(.skCaption).foregroundStyle(.white.opacity(0.55)).lineLimit(1)
            }
            Spacer()
            Image(systemName: "plus.circle.fill").foregroundStyle(.skAccent)
        }
        .padding(.vertical, 4)
        .contentShape(Rectangle())
    }
}
