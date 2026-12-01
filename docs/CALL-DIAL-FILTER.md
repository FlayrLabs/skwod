# Dial-time address filter for calls (design note, build 53)

Status: **not implemented**. This note records what was checked and what is recommended. Doing
it on one platform only would leave the other one open, so build 53 does neither.

## The gap

`skwod-core/src/call_url.rs` checks the call-server URL the host hands out (`/api/voice/token`):
an IP must be global unicast, and a name must not be local and every address it resolves to must
be global (SECURITY.md, "Voice / video"). After that check the app gives the **name** to the
LiveKit SDK, and the SDK looks it up again when it dials. A name whose answer changes between
the two lookups (DNS rebinding) gets past the check. What gets through: the SDK's requests to that
address (below) carrying a call token the host itself issued.

## What the SDKs dial with a host-supplied name

| Request | Apple (client-sdk-swift 2.19.0, patched) | Android (livekit-android 2.27.0) |
|---|---|---|
| Signalling WebSocket `wss://host/rtc` | `URLSessionWebSocketTask` (`Support/Network/WebSocket.swift`) | OkHttp |
| Connect-failure check `https://host/rtc/validate` | `URLSession` (`Support/Network/HTTP.swift`) | OkHttp |
| Region list `https://host/settings/regions` (LiveKit Cloud names only) | `URLSession` (`Core/RegionManager.swift`) | OkHttp |
| TURN servers and ICE candidates the SFU sends | WebRTC (native), not the SDK's HTTP stack | WebRTC (native) |

Two separate surfaces:

1. **The SDK's HTTP and WebSocket requests**, which go to the checked name. This is the rebinding
   gap.
2. **What the SFU tells WebRTC to contact**: ICE candidates (IP and port) and TURN URLs. The host
   runs or chooses the SFU, so a malicious owner does not need rebinding for this: it can list
   any address as a candidate, and WebRTC sends STUN binding requests (and, for a TURN URL, a
   TURN allocation) to it. No check in the core sees these. The rebinding fix does not cover them
   either, so it needs its own work (see "ICE and TURN").

## Options for surface 1

**A. A resolver hook in each SDK.**

- Android: OkHttp takes a custom `Dns`. A `Dns` that resolves the name and returns only global
  addresses filters at dial time and keeps TLS as it is (SNI and certificate checked against the
  name). livekit-android lets the app pass its own `OkHttpClient` through `LiveKitOverrides`.
  This needs to be confirmed against the 2.27.0 artifact before it is relied on; it was not in
  the local Gradle cache when this note was written. It is small and unit-testable with a fake
  upstream `Dns`.
- Apple: `URLSession` has no resolver hook. The only way to dial an address chosen in advance
  with SNI kept is Network.framework: an `NWConnection` to the pinned IP, with
  `NWProtocolWebSocket`, `sec_protocol_options_set_tls_server_name(name)` and a verify block
  that checks the chain against the name (`SecPolicyCreateSSL(true, name)`). That means a larger
  patch to the SDK's `WebSocket.swift` and `HTTP.swift`, carried on every SDK update, on top of
  the existing `livekit-swift.patch`.

**B. The core dials, and the apps talk to the core.** The core already gives the apps a loopback
tunnel URL for the p2p call path (`ws://127.0.0.1:<port>/<secret>/lk`), and both apps already
treat that URL as the call server. For a direct (https) call server the core would:

1. resolve the name once and keep only global addresses (as `call_url.rs` does today);
2. open the TLS connection itself to that pinned address, with SNI and certificate verification
   for the **name** (rustls with the platform roots, as `skwod-net` does);
3. serve it to the app on the same kind of loopback tunnel URL, forwarding the WebSocket upgrade
   and the `/rtc/validate` request, and refusing everything else.

What is checked is then what is dialed, with one implementation in Rust for both apps, tested in
the core without either app. Costs: signalling (not media) passes through the core process; the
core needs an HTTP/WebSocket forwarder for the https case (the p2p tunnel forwards over iroh,
not TLS); and the tunnel's secret path and loopback-only binding rules (SECURITY.md, "The
loopback front and other local processes") apply to one more listener. The SDK's region lookup
only happens for LiveKit Cloud names, which a self-hosted call server does not use. The tunnel
would refuse it like any other path.

**C. Pin the IP in the URL** (`wss://203.0.113.7/rtc`) and override the Host header. Rejected:
TLS then has no SNI (an IP literal sends none), so a call server behind a reverse proxy that
chooses the certificate by SNI fails, and certificate verification against the name would need
custom trust code on both platforms anyway.

## Recommendation

Option **B**. Of the three, it is the only one that closes the gap the same way on both
platforms, puts the check and the dial in one place, and can be tested in the core. Option A is
a fair interim step for Android alone, but it would leave Apple open, so it should not ship on
its own.

Suggested shape: `call_url::check` returns the pinned addresses with the verdict; a
`call_tunnel` module in skwod-core (next to the p2p tunnel) serves `wss`/`https` upstreams from
them. Tests: a name whose second lookup answers loopback is still dialed at the first, global
address. The certificate is verified for the name, not the IP. Nothing but the upgrade and
`/rtc/validate` is forwarded. The tunnel refuses a request without its secret path.

## ICE and TURN (surface 2)

Neither SDK exposes a hook on the candidates or ICE servers that the SFU sends. Filtering them
needs one of these:

- the SDK patch (Apple) and an SDK fork or reflection (Android) to drop non-global remote
  candidates and TURN URLs before they reach the peer connection;
- or relaying all media through a TURN server the core picks (`iceTransportPolicy = relay`), so
  WebRTC itself contacts only that server.

What a malicious owner can do here today is send STUN binding requests (plus TURN allocations)
from the member's device to addresses of its choice. These are small, fixed-format UDP/TCP
packets, not arbitrary payloads. This is a larger, separate item. The ROADMAP lists it next to
this one.
