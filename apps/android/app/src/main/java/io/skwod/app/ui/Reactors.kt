package io.skwod.app

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * "See who reacted" (like the iPhone's ReactorsView): All, then one tab per emoji with its count;
 * under it the people. Reactions are end-to-end encrypted, so who reacted is known only from this
 * device's own copy. Pure parts are unit-tested (ReactorRuleTest).
 */
object ReactorRule {
    const val ALL = ""

    /** (user id, emoji) rows for a tab: All lists each person once per emoji they used. */
    fun rows(pills: List<ReactionPill>, tab: String): List<Pair<String, String>> =
        pills.filter { tab == ALL || it.emoji == tab }.flatMap { p -> p.who.map { it to p.emoji } }

    fun total(pills: List<ReactionPill>): Int = pills.sumOf { maxOf(it.count, it.who.size) }
}

@Composable
fun ReactorsDialog(pills: List<ReactionPill>, initial: String, nameOf: (String) -> String, onClose: () -> Unit) {
    var tab by remember { mutableStateOf(initial) }
    AlertDialog(onDismissRequest = onClose,
        title = { Text("Reactions") },
        text = {
            Column {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    ReactorTab(tab == ReactorRule.ALL, { tab = ReactorRule.ALL }) { Text("All ${ReactorRule.total(pills)}", fontSize = 14.sp) }
                    for (p in pills) ReactorTab(tab == p.emoji, { tab = p.emoji }) {
                        EmojiGlyph(p.emoji, 18.sp); Text(" ${p.count}", fontSize = 14.sp)
                    }
                }
                Spacer(Modifier.padding(top = 8.dp))
                val rows = ReactorRule.rows(pills, tab)
                if (rows.isEmpty()) Text("Nobody yet.", color = inkA(0.6f))
                LazyColumn(Modifier.heightIn(max = 360.dp)) {
                    items(rows) { (id, emoji) ->
                        Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                            val name = nameOf(id)
                            TappableAvatar(AvatarStore.userKey(id), name, size = 34)
                            Spacer(Modifier.width(10.dp))
                            Text(name, color = SkInk, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                            if (tab == ReactorRule.ALL) EmojiGlyph(emoji, 20.sp)
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onClose) { Text("Done") } })
}

@Composable
private fun ReactorTab(selected: Boolean, onClick: () -> Unit, content: @Composable () -> Unit) {
    Row(Modifier.background(if (selected) SkAccent.copy(alpha = 0.28f) else SkInk.copy(alpha = 0.08f), RoundedCornerShape(4.dp))
        .clickable(onClick = onClick).padding(horizontal = 10.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically) { content() }
}

/** "Select Text…": the message's text, selectable, so part of it can be copied. */
@Composable
fun SelectTextDialog(text: String, onClose: () -> Unit) {
    AlertDialog(onDismissRequest = onClose,
        title = { Text("Select text") },
        text = { SelectionContainer { Text(text, color = SkInk, fontSize = 16.sp) } },
        confirmButton = { TextButton(onClick = onClose) { Text("Done") } })
}
