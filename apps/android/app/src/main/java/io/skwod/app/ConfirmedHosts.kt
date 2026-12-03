package io.skwod.app

import android.content.Context

/**
 * Hosts the person said yes to in "Sign in to …?" ([AccountFlow.confirmHost]), by their stored
 * address — addresses only, nothing secret. Build 54 review: a skwod's entry goes when this
 * phone signs out of (leaves) or forgets that skwod (erase, account deleted), and the whole list
 * goes once no other skwod is left, so the list never outlives what it vouched for.
 */
object ConfirmedHosts {
    private const val PREFS = "skwod-confirmed-hosts"
    private const val KEY = "list"

    /**
     * The list after a skwod at [forgotten] was forgotten, with [remaining] the stored addresses
     * of the skwods still on this phone: that address goes unless another entry still uses it;
     * with none left, everything goes. Pure.
     */
    fun after(list: Set<String>, forgotten: String, remaining: Collection<String>): Set<String> = when {
        remaining.isEmpty() -> emptySet()
        forgotten in remaining -> list
        else -> list - forgotten
    }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun all(ctx: Context): Set<String> = prefs(ctx).getStringSet(KEY, emptySet())?.toSet() ?: emptySet()

    fun add(ctx: Context, address: String): Set<String> {
        val next = all(ctx) + address
        prefs(ctx).edit().putStringSet(KEY, next).apply()
        return next
    }

    fun forgot(ctx: Context, address: String, remaining: Collection<String>) {
        val now = all(ctx)
        val next = after(now, address, remaining)
        if (next == now) return
        prefs(ctx).edit().apply { if (next.isEmpty()) clear() else putStringSet(KEY, next) }.commit()
    }
}
