package io.skwod.app

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

/**
 * DEBUG BUILDS ONLY: a conversation that opens the hard way (rows late, a catch-up that replaces
 * the window, rows that grow), logging where the list is on every frame (tag SCROLLLAB).
 */
class ScrollLabActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            SkwodTheme {
                val st = rememberLazyListState()
                var rows by remember { mutableStateOf(emptyList<Int>()) }
                var grown by remember { mutableStateOf(false) }
                var atBottom by remember { mutableStateOf(true) }
                LaunchedEffect(Unit) { snapshotFlow { st.showsNewest() to st.isScrollInProgress }.collect { (e, sc) -> atBottom = ChatScrollRule.stillAtBottom(atBottom, sc, e) } }
                LaunchedEffect(Unit) { while (true) { withFrameNanos { }
                    if (rows.isNotEmpty()) { val v = st.layoutInfo.visibleItemsInfo.firstOrNull(); Log.d("SCROLLLAB", "lowest=${v?.key} newest=${rows.last()} offset=${st.firstVisibleItemScrollOffset}") } } }
                LaunchedEffect(Unit) {
                    delay(400); rows = (1..60).toList()
                    delay(400); rows = (30..95).toList()     // the catch-up: another window
                    delay(400); grown = true                 // pictures load
                    delay(400); rows = rows + 96
                    delay(400); st.scrollToItem(20); atBottom = false
                    delay(400); Log.d("SCROLLLAB", "READING"); rows = rows + 97
                    delay(400); Log.d("SCROLLLAB", "DONE")
                }
                StayAtNewest(st, rows.lastOrNull()?.toString(), atBottom)
                LazyColumn(Modifier.fillMaxSize(), state = st, reverseLayout = true, verticalArrangement = Arrangement.Top,
                    contentPadding = PaddingValues(bottom = ChatComfort.BOTTOM_GAP)) {
                    items(rows.size, key = { rows[rows.lastIndex - it].toString() }) { n ->
                        val r = rows[rows.lastIndex - n]
                        Column { Text("message $r", color = Color.White); Spacer(Modifier.height(if (grown && r % 3 == 0) 180.dp else 24.dp)) }
                    }
                    item { Text("Load older", color = SkAccent) }
                }
            }
        }
    }
}
