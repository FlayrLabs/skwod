package io.skwod.app

/**
 * Squid emoji: the Android maintainer's own face emoji, drawn as the Skwod squid (Outline set,
 * assets/squid/outline/<name>.png). Only how THIS phone draws faces: the message still carries the
 * normal emoji character, so everyone else sees their own emoji. Everything that isn't a face
 * keeps the chosen font (blobs). Pure (unit-tested).
 */
object SquidEmoji {
    const val DIR = "squid/outline"

    /** The face emoji (without variation selectors) and the squid drawing that replaces each. */
    private val faces: Map<String, String> = mapOf(
        "😀" to "grinning",
        "😃" to "grinning",
        "😄" to "smile",
        "😁" to "grin",
        "😆" to "laughing",
        "😅" to "sweat_smile",
        "😂" to "joy",
        "🤣" to "rofl",
        "🙂" to "slight_smile",
        "🙃" to "upside_down",
        "😊" to "blush",
        "☺" to "blush",
        "😇" to "innocent",
        "😌" to "relieved",
        "😉" to "wink",
        "😍" to "heart_eyes",
        "🥰" to "smiling_hearts",
        "🤩" to "star_struck",
        "😘" to "kissing_heart",
        "😗" to "kissing",
        "😙" to "kissing",
        "😚" to "kissing_closed",
        "😋" to "yum",
        "😛" to "tongue",
        "😜" to "tongue_wink",
        "😝" to "tongue_squint",
        "🤪" to "zany",
        "😎" to "cool",
        "🤓" to "nerd",
        "🤔" to "thinking",
        "🤨" to "raised_brow",
        "😐" to "neutral",
        "😑" to "expressionless",
        "😶" to "no_mouth",
        "😏" to "smirk",
        "😒" to "unamused",
        "🙄" to "eye_roll",
        "😬" to "grimace",
        "😔" to "pensive",
        "😞" to "sad",
        "🙁" to "sad",
        "☹" to "sad",
        "😟" to "sad",
        "😕" to "sad",
        "😢" to "cry",
        "🥲" to "cry",
        "😭" to "sob",
        "🥺" to "pleading",
        "😳" to "flushed",
        "😮" to "open_mouth",
        "😯" to "open_mouth",
        "😲" to "open_mouth",
        "😱" to "scream",
        "😨" to "scream",
        "😰" to "scream",
        "😧" to "scream",
        "😦" to "scream",
        "😠" to "angry",
        "😤" to "angry",
        "😡" to "rage",
        "🤬" to "rage",
        "😖" to "confounded",
        "😣" to "confounded",
        "😫" to "confounded",
        "😩" to "confounded",
        "🥴" to "woozy",
        "😴" to "sleeping",
        "😪" to "sleeping",
        "🥱" to "yawning",
        "🤤" to "drool",
        "🤦" to "facepalm",
    ).mapKeys { (k, _) -> plain(k) }

    val names: Set<String> get() = faces.values.toSet()

    private fun plain(s: String) = s.replace("️", "")

    private const val FACEPALM = 0x1F926
    private const val ZWJ = 0x200D

    /** The squid drawing for one emoji (any skin tone or gender of 🤦 is the squid facepalm), or null. */
    fun nameFor(emoji: String): String? {
        if (emoji.isEmpty()) return null
        if (emoji.codePointAt(0) == FACEPALM) return "facepalm"
        return faces[plain(emoji)]
    }

    /** One piece of text: plain text, or one emoji drawn as the squid [name]. */
    data class Piece(val start: Int, val end: Int, val name: String?)

    /**
     * Splits [s] into plain text and squid faces. An emoji runs on through variation selectors,
     * skin tones and zero-width-joined parts, so "🤦🏽‍♀️" is one piece and "❤️‍🔥" isn't half replaced.
     */
    fun split(s: String): List<Piece> {
        val out = ArrayList<Piece>()
        var textStart = 0; var i = 0
        while (i < s.length) {
            val cp = s.codePointAt(i)
            if (cp < 0x2600) { i += Character.charCount(cp); continue }
            var end = i + Character.charCount(cp)
            while (end < s.length) {
                val next = s.codePointAt(end)
                end += when {
                    next == 0xFE0F || next in 0x1F3FB..0x1F3FF -> Character.charCount(next)
                    next == ZWJ && end + 1 < s.length -> 1 + Character.charCount(s.codePointAt(end + 1))
                    else -> break
                }
            }
            val name = nameFor(s.substring(i, end))
            if (name != null) {
                if (i > textStart) out.add(Piece(textStart, i, null))
                out.add(Piece(i, end, name)); textStart = end
            }
            i = end
        }
        if (textStart < s.length) out.add(Piece(textStart, s.length, null))
        return out
    }

    fun hasFace(s: String): Boolean = split(s).any { it.name != null }
}
