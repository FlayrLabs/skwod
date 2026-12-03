package io.skwod.app

import okhttp3.Request
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

class CallSignalAuthTest {
    private fun req(url: String, auth: String? = "Bearer aa.bb.cc") =
        Request.Builder().url(url).apply { auth?.let { header("Authorization", it) } }.build()

    @Test fun theTunnelGetsTheTokenInTheQuery() {
        for (p in listOf("rtc", "rtc/v1", "rtc/validate")) {
            val r = CallSignalAuth.rewrite(req("http://127.0.0.1:4000/secret/lk/$p?sdk=android"))
            assertEquals("aa.bb.cc", r.url.queryParameter("access_token"))
            assertEquals("android", r.url.queryParameter("sdk"))
            assertNull(r.header("Authorization"))
        }
    }

    @Test fun anythingElseIsLeftAlone() {
        for (r in listOf(
            req("https://calls.example/rtc"), req("https://calls.example/secret/lk/rtc"),
            req("http://127.0.0.1:4000/secret/api/me"), req("http://127.0.0.1:4000/secret/lk/rtc", null),
            req("http://127.0.0.1:4000/secret/lk/rtc", "Bearer front-abc"),
            req("http://127.0.0.1:4000/secret/lk/rtc?access_token=x.y.z"),
        )) assertSame(r, CallSignalAuth.rewrite(r))
    }
}
