package io.skwod.app

import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response

/**
 * Calls: LiveKit's Android SDK sends its room token in `Authorization`, but the core's front
 * (core/skwod-net proxy.rs, since build 51) removes that header on the call path, and the host then
 * refuses the join (400), shown as "Couldn't reach the host". The host accepts the same token in
 * the query, as the other apps send it, so it is moved there: on this device's own tunnel only
 * (ws://127.0.0.1/…/lk/…). A call server elsewhere gets the SDK's request unchanged.
 */
object CallSignalAuth : Interceptor {
    private val TUNNEL = Regex("^/[^/]+/lk/rtc(/.*)?$")

    fun rewrite(req: Request): Request {
        if (req.url.host != "127.0.0.1" || !TUNNEL.matches(req.url.encodedPath)) return req
        val token = req.headers("Authorization").singleOrNull()
            ?.takeIf { it.startsWith("Bearer ") }?.removePrefix("Bearer ")?.trim() ?: return req
        if (token.split('.').size != 3 || req.url.queryParameter("access_token") != null) return req
        return req.newBuilder().removeHeader("Authorization")
            .url(req.url.newBuilder().addQueryParameter("access_token", token).build()).build()
    }

    override fun intercept(chain: Interceptor.Chain): Response = chain.proceed(rewrite(chain.request()))

    fun client(): OkHttpClient = OkHttpClient.Builder().addInterceptor(this).build()
}
