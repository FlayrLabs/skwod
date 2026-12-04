package io.skwod.app

import android.app.SearchManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.MediaStore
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
 * A song card names an Apple Music song. For Spotify, only its title and artist are handed to the
 * Spotify app, which finds the song itself: nothing is looked up or sent by Skwod, and no address
 * from the card is used. (The free matching services closed their public access.) Pure: unit-tested.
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

    /** Play it in Spotify; else Spotify's search; else the Spotify website. */
    fun open(ctx: Context, t: MusicTrack) {
        if (query(t).isEmpty()) return
        val play = Intent(MediaStore.INTENT_ACTION_MEDIA_PLAY_FROM_SEARCH).setPackage(PACKAGE)
            .putExtra(MediaStore.EXTRA_MEDIA_FOCUS, "vnd.android.cursor.item/audio")
            .putExtra(MediaStore.EXTRA_MEDIA_TITLE, title(t))
            .putExtra(MediaStore.EXTRA_MEDIA_ARTIST, artist(t))
            .putExtra(SearchManager.QUERY, query(t))
        if (runCatching { ctx.startActivity(play) }.isFailure) search(ctx, t)
    }

    /** Spotify never says whether it found the song: the card offers its search as well. */
    fun search(ctx: Context, t: MusicTrack) {
        val app = Intent(Intent.ACTION_VIEW, Uri.parse(searchUri(t))).setPackage(PACKAGE)
        val web = Intent(Intent.ACTION_VIEW, Uri.parse(webUrl(t)))
        for (i in listOf(app, web)) if (runCatching { ctx.startActivity(i) }.isSuccess) return
    }
}
