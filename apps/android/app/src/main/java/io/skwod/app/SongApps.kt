package io.skwod.app

import android.content.Context
import android.content.Intent
import android.net.Uri
import java.net.URLEncoder

/** Settings → Appearance → Songs: where a shared song opens. Only on this phone; cards are sent as before. */
enum class SongApp(val label: String) {
    APPLE("Apple Music"), SPOTIFY("Spotify");
    companion object { fun of(name: String?): SongApp = entries.firstOrNull { it.name == name } ?: APPLE }
}

/** The one question about it: due after a first join, kept until answered or dismissed, then never again. */
enum class SongPrompt {
    NOT_YET, DUE, ANSWERED;
    fun joined(): SongPrompt = if (this == NOT_YET) DUE else this
    fun answered(): SongPrompt = ANSWERED
    companion object { fun of(name: String?): SongPrompt = entries.firstOrNull { it.name == name } ?: NOT_YET }
}

/**
 * A song card names an Apple Music song. With Spotify chosen, a tap (and only a tap) asks
 * ListenBrainz' open lookup for the Spotify track with that title and artist; nothing about the
 * user is sent, and no address from the card is used. No match: Spotify's search. The answer is
 * believed only if it has a Spotify track id's shape. Unit-tested.
 */
object SpotifySong {
    const val PACKAGE = "com.spotify.music"
    private const val MAX = 200
    private val FEAT = Regex("""\s*[(\[](?:feat\.?|ft\.?|featuring|with)\s[^)\]]*[)\]]""", RegexOption.IGNORE_CASE)

    private fun clean(s: String) = s.map { if (it.isISOControl()) ' ' else it }.joinToString("")
        .replace(Regex("\\s+"), " ").trim().take(MAX)

    /** Apple writes guests into the title ("Song (feat. X)"); Spotify often doesn't. */
    fun title(t: MusicTrack): String = clean(t.title).let { full -> full.replace(FEAT, "").trim().ifEmpty { full } }
    fun artist(t: MusicTrack): String = clean(t.artist)
    fun query(t: MusicTrack): String = listOf(title(t), artist(t)).filter { it.isNotEmpty() }.joinToString(" ")

    private fun encoded(t: MusicTrack) = URLEncoder.encode(query(t), "UTF-8").replace("+", "%20")
    fun searchUri(t: MusicTrack): String = "spotify:search:" + encoded(t)
    fun webUrl(t: MusicTrack): String = "https://open.spotify.com/search/" + encoded(t)

    const val HOST = "labs.api.listenbrainz.org"
    private const val MAX_BYTES = 64 * 1024L
    private val ID = Regex("[A-Za-z0-9]{22}")

    /** What to ask, in order: as written on the card, then without guests. */
    fun asks(t: MusicTrack): List<Pair<String, String>> {
        val first = artist(t).split(Regex("\\s*(?:,|&| feat\\.? | x )\\s*", RegexOption.IGNORE_CASE)).first().trim().ifEmpty { artist(t) }
        return listOf(artist(t) to clean(t.title), first to title(t)).filter { it.first.isNotEmpty() && it.second.isNotEmpty() }.distinct()
    }
    fun lookupUrl(artist: String, title: String): String =
        "https://$HOST/spotify-id-from-metadata/json?artist_name=" + URLEncoder.encode(artist, "UTF-8") +
            "&release_name=&track_name=" + URLEncoder.encode(title, "UTF-8")
    /** The first Spotify track id in the answer. */
    fun parse(json: String): String? = try {
        val ids = org.json.JSONArray(json).optJSONObject(0)?.optJSONArray("spotify_track_ids")
        (0 until (ids?.length() ?: 0)).map { ids!!.optString(it) }.firstOrNull { ID.matches(it) }
    } catch (_: Exception) { null }

    private val found = java.util.Collections.synchronizedMap(object : LinkedHashMap<String, String>() {
        override fun removeEldestEntry(e: MutableMap.MutableEntry<String, String>?) = size > 200
    })
    private val http by lazy {
        okhttp3.OkHttpClient.Builder().followRedirects(false).followSslRedirects(false)
            .callTimeout(4, java.util.concurrent.TimeUnit.SECONDS).build()
    }
    private fun ask(url: String): String? = try {
        http.newCall(okhttp3.Request.Builder().url(url).header("Accept", "application/json").build()).execute().use { r ->
            val src = if (r.isSuccessful) r.body?.source() else null
            if (src == null) null else { src.request(MAX_BYTES + 1); if (src.buffer.size > MAX_BYTES) null else parse(src.buffer.readUtf8()) }
        }
    } catch (_: Exception) { null }

    /** The exact track in Spotify; none known (or no answer in time): Spotify's search. */
    suspend fun open(ctx: Context, t: MusicTrack) {
        if (query(t).isEmpty()) return
        val id = found[query(t)] ?: kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            asks(t).firstNotNullOfOrNull { (a, n) -> ask(lookupUrl(a, n)) }
        }?.also { found[query(t)] = it }
        if (id == null) { search(ctx, t); return }
        val app = Intent(Intent.ACTION_VIEW, Uri.parse("spotify:track:$id")).setPackage(PACKAGE)
        val web = Intent(Intent.ACTION_VIEW, Uri.parse("https://open.spotify.com/track/$id"))
        for (i in listOf(app, web)) if (runCatching { ctx.startActivity(i) }.isSuccess) return
    }

    /** Also offered on the card, for when the lookup picked another version. */
    fun search(ctx: Context, t: MusicTrack) {
        val app = Intent(Intent.ACTION_VIEW, Uri.parse(searchUri(t))).setPackage(PACKAGE)
        val web = Intent(Intent.ACTION_VIEW, Uri.parse(webUrl(t)))
        for (i in listOf(app, web)) if (runCatching { ctx.startActivity(i) }.isSuccess) return
    }
}
