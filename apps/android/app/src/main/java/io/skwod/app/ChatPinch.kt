package io.skwod.app

import android.content.Context
import android.view.MotionEvent
import android.view.ScaleGestureDetector

/**
 * Pinch to make conversation text bigger or smaller, like Google Messages.
 *
 * It listens at the WINDOW (MainActivity.dispatchTouchEvent), before the conversation list sees
 * the touch, so the list's own scrolling can never swallow the second finger: a two-finger pinch
 * that starts on the conversation ([area], set by the list) always resizes the text. Once a pinch
 * is recognised the list gets a cancel and sees nothing more of that gesture (no jump, no
 * long-press). One finger is never touched. The size is shared by every chat and kept
 * (ui/ChatComfort.kt `ChatTextScale`).
 */
object ChatPinch {
    // The conversation on screen: who it is, where it is (window pixels: left, top, right,
    // bottom) and what a pinch does to it. Only one chat is shown at a time; a chat that leaves
    // clears these only if they are still its own.
    private var owner: Any? = null
    private var area: FloatArray? = null
    private var scale: ((Float) -> Unit)? = null
    private var commit: (() -> Unit)? = null

    fun attach(who: Any, onScale: (Float) -> Unit, onEnd: () -> Unit) { owner = who; scale = onScale; commit = onEnd }
    fun place(who: Any, bounds: FloatArray) { if (owner === who) area = bounds }
    fun detach(who: Any) { if (owner === who) { owner = null; area = null; scale = null; commit = null } }

    private var detector: ScaleGestureDetector? = null
    private var tracking = false     // this gesture started on the conversation
    private var cancel: (() -> Unit)? = null   // for the event being handled only, never kept
    private var pinching = false     // a pinch was recognised: the rest of the gesture is ours

    internal fun inside(a: FloatArray?, x: Float, y: Float): Boolean =
        a != null && x >= a[0] && x <= a[2] && y >= a[1] && y <= a[3]

    /**
     * Feed every window touch. Returns true when the event belongs to a pinch and must not reach
     * the app; [cancelChildren] is called once when a pinch starts.
     */
    fun onTouch(ctx: Context, ev: MotionEvent, cancelChildren: () -> Unit): Boolean {
        val d = detector ?: ScaleGestureDetector(ctx.applicationContext, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            override fun onScaleBegin(det: ScaleGestureDetector): Boolean = tracking && scale != null
            override fun onScale(det: ScaleGestureDetector): Boolean {
                if (!pinching) { pinching = true; cancel?.invoke() }
                scale?.invoke(det.scaleFactor)
                return true
            }
        }).also { it.isQuickScaleEnabled = false; detector = it }
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> { tracking = inside(area, ev.x, ev.y); pinching = false }
        }
        // The detector outlives the activity: it is lent this event's cancel and gives it back.
        cancel = cancelChildren
        try { if (tracking) d.onTouchEvent(ev) } finally { cancel = null }
        val ours = pinching
        if (ev.actionMasked == MotionEvent.ACTION_UP || ev.actionMasked == MotionEvent.ACTION_CANCEL) {
            if (pinching) commit?.invoke()
            tracking = false; pinching = false
        }
        return ours
    }
}
