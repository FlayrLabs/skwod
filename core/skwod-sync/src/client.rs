//! Server API + realtime client.
//!
//! [`ApiClient`] is a thin typed wrapper over the Phase-2 REST API (opaque ciphertext in/out —
//! this layer never sees plaintext; the [`crate::engine`] encrypts before calling it).
//! [`RealtimeClient`] owns the WebSocket: connect, auth, (re)subscribe, and yield events; the
//! caller reconnects and backfills over REST after a gap.

use serde::de::DeserializeOwned;
use serde_json::{json, Value};

/// Hard cap on a response body we will buffer (bytes). The server is untrusted; without a cap a
/// hostile or buggy server could stream an unbounded body and exhaust memory. 8 MiB comfortably
/// covers any JSON response this client expects (message pages are ciphertext-bounded).
const MAX_RESPONSE: usize = 8 * 1024 * 1024;

/// Read a response body into a `String`, aborting if it exceeds `max` bytes. Streams chunk-by-chunk
/// so a chunked/unknown-length body can't blow past the cap (the `Content-Length` fast-path only
/// catches servers that honestly advertise the size).
async fn read_body_capped(mut res: reqwest::Response, max: usize) -> Result<String, ClientError> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| ClientError::Transport(e.to_string()))? {
        if buf.len() + chunk.len() > max {
            return Err(ClientError::Transport("response body exceeds maximum size".into()));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|_| ClientError::Shape)
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// `retry_after`: the seconds a `Retry-After` header asked for (delta-seconds only; capped
    /// at [`MAX_RETRY_AFTER_S`]), when the answer carried one. Not part of the message: the apps
    /// read `http status <NNN>: <body>` from it.
    #[error("http status {status}: {body}")]
    Status { status: u16, body: String, retry_after: Option<u64> },
    #[error("transport error: {0}")]
    Transport(String),
    /// Build 65: NOT sent — nothing of the request reached the host, said by the core itself and
    /// typed (`why`), never read from a message. Shown like `Transport` (same text).
    #[error("transport error: {detail}")]
    NotSent { why: Unsent, detail: String },
    /// Build 65: sent (or maybe sent), and no answer came: the host may have acted on it. Shown
    /// like `Transport` (same text).
    #[error("transport error: {0}")]
    NoAnswer(String),
    #[error("unexpected response shape")]
    Shape,
    /// NOT sent: this client presents a front credential that is not the one signed in there now
    /// (another sign-in, a sign-out, a re-key). Local — it says nothing about the session on the
    /// host; the app binds again.
    #[error("this connection's sign-in was replaced; reconnecting")]
    StaleCredential,
}

/// Build 65: why a request was NOT sent ([`ClientError::NotSent`]). Only the core's own refusals
/// and failures before a request was written are here — never anything a host said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsent {
    /// The front is being checked (the app was away): asked again once it is proved ours.
    Checking,
    /// No connection to the host could be made in time (for an anonymous request: no throwaway
    /// member could be dialed; for a direct one: the TCP/TLS connect failed).
    Undialed,
    /// The session's throwaways (or the time to wait for one) ran out.
    Busy,
    /// The session (or its front) is gone: this client reaches nothing any more.
    Closed,
    /// Relays were turned off for this process: the dial was refused by the relay gate.
    RelaysOff,
}

impl Unsent {
    /// Worth trying the same request again (the same client, a moment later).
    pub fn retryable(self) -> bool {
        matches!(self, Unsent::Checking | Unsent::Undialed | Unsent::Busy)
    }
}

/// Build 65: what a [`FrontTransport`] / [`SealedTransport`] says when it brings back no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unanswered {
    /// Nothing was sent, and why.
    NotSent(Unsent),
    /// Sent (or maybe sent), and no answer came.
    NoAnswer,
}

/// What a client knows about the session behind its token ([`ApiClient::session_check`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCheck {
    Valid,
    /// The HOST refused this client's CURRENT token, twice.
    Ended,
    /// Nothing is known: no answer, nothing sent, or not about the current token.
    Unknown,
}

/// The app build this core ships in. Named on every authenticated request (`x-skwod-build`) so
/// a server can tell a build that can no longer take part to update, in words — instead of the
/// guessing it has to do for builds ≤ 43, which named nothing. Bump with the wire format.
pub const CLIENT_BUILD: u32 = 44;
const BUILD_HEADER: &str = "x-skwod-build";

/// Is `id` a blob id as a server mints them — a canonical, lowercase, hyphenated UUID?
///
/// A blob id comes from the SERVER, and it ends up in two places a server must not be able to
/// write into: a request path, and the attachment descriptor inside an end-to-end encrypted
/// message (which recipients take as the sender's words). Anything that is not exactly a UUID
/// is refused wherever one is received or used.
pub fn valid_blob_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// What a chunk upload was told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkOutcome {
    /// Accepted; the blob now holds this many bytes, and is (or is not) complete.
    Accepted { offset: u64, complete: bool },
    /// The server holds a different number of bytes than the chunk assumed: continue from here.
    Mismatch { offset: u64 },
}

/// Typed REST client. Cheap to clone (shares the reqwest pool).
#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
    /// Build 53: the credential-less client of the ANONYMOUS requests (sealed-sender deposits,
    /// the trust root, the session-less pair request and its claims). Each request goes out on a
    /// connection of its own — never the signed-in client's ([`ApiClient::anonymous`]).
    sealed: bool,
    /// Build 53 (review M2): how many requests the signed-in side of this client has made — so a
    /// flow can tell whether one sat between two of its anonymous requests (it then ends the
    /// anonymous window first: [`ApiClient::end_anonymous_window`]). Shared by its clones.
    sent: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Anonymous windows this client ended (tests).
    windows: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// Reject plaintext `http://` to a NON-loopback host — the bearer token + E2EE routing metadata
/// would travel in the clear to a passive network attacker. Only loopback LITERALS
/// (`localhost`/`127.0.0.1`/`::1`) stay allowed — the host's own connection to its bundled server.
/// `.local` (mDNS) names are NOT exempt: they resolve over a real LAN a passive attacker can watch,
/// so they must use TLS like any other remote address.
fn is_insecure_remote(url: &str) -> bool {
    plaintext_to_remote(url, "http")
}

/// Redirects are never followed. A skwod answers every route itself and sends none, and the
/// plaintext check above is made on the base URL only: a followed redirect sends the request on
/// to wherever `Location` says, `http://` to a remote host included, without that check (and a
/// `307`/`308` repeats the method and body: a password at sign-in). A `3xx` is handed back as
/// the answer it is, an error.
pub(crate) fn no_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::none()
}

/// Build 52: is `url` a `plain`-scheme (`http`, `ws`) URL to anything but a loopback literal?
/// Decided on the URL as the HTTP stack will parse it — not on a prefix of the string — so the
/// unusual spellings are judged by where they actually go: `HTTP://`, leading blanks,
/// `http:host` / `http:/host` (taken as `http://host`), `http://localhost:pw@evil.example`
/// (userinfo: the host is evil.example), `http://[::1]:8080` (allowed), trailing dots, and IPv4
/// in decimal or hex (normalised by the parser). Userinfo is refused outright, and a URL that
/// does not parse counts as insecure (nothing would be sent to it anyway).
pub(crate) fn plaintext_to_remote(url: &str, plain: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else { return true };
    if parsed.scheme() != plain {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return true;
    }
    // (The parser has lower-cased the name and normalised address literals.)
    let loopback = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    !loopback
}

#[cfg(test)]
mod remote_tests {
    use super::*;

    /// Build 52: the remote-address check on unusual hosts.
    #[test]
    fn plaintext_is_judged_by_where_the_url_really_goes() {
        for ok in ["http://localhost:8080", "http://127.0.0.1:8080/x", "http://[::1]:8080", "http://[::1]", "http://LOCALHOST:1", "https://skwod.example", "https://user@skwod.example"] {
            assert!(!is_insecure_remote(ok), "{ok} is allowed");
        }
        for bad in [
            "http://skwod.example",
            "HTTP://skwod.example",                // the scheme in capitals
            " http://skwod.example",               // leading blank
            "http:skwod.example",                  // no slashes: still http://skwod.example
            "http:/skwod.example",
            "http://localhost:pw@skwod.example",   // userinfo: the host is skwod.example
            "http://localhost@skwod.example",
            "http://127.0.0.1@skwod.example",
            "http://user:pw@localhost:8080",       // userinfo, even to loopback
            "http://127.0.0.1.skwod.example",
            "http://localhost.skwod.example",
            "http://192.168.1.10:8080",
            "http://[::ffff:8.8.8.8]",
            "http://0x08080808",                   // 8.8.8.8 in hex
            "http://not a url",
        ] {
            assert!(is_insecure_remote(bad), "{bad:?} must be refused");
        }
        assert!(plaintext_to_remote("WS://skwod.example/api/ws", "ws"));
        assert!(plaintext_to_remote("ws://localhost:pw@skwod.example/api/ws", "ws"));
        assert!(!plaintext_to_remote("ws://[::1]:9/api/ws", "ws"));
        assert!(!plaintext_to_remote("wss://skwod.example/api/ws", "ws"));
    }
}

/// Base URLs of loopback proxies that were closed (`retire_base`). Once a session's proxy lets go
/// of its port another local process could listen there, so a client built for that URL — one a
/// screen may still hold — never sends anything (its bearer token above all) to it again.
fn retired() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static RETIRED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = std::sync::OnceLock::new();
    RETIRED.get_or_init(Default::default)
}

/// Mark a loopback proxy's base URL as closed for good (called before its port is released).
pub fn retire_base(base_url: &str) {
    let mut set = retired().lock().unwrap_or_else(|e| e.into_inner());
    // Bounded: a front URL carries 128 random bits and is never reused, so forgetting the
    // oldest of many costs nothing (fronts that are gone also fail closed by shape).
    if set.len() >= MAX_RETIRED { set.clear(); }
    set.insert(base_url.trim_end_matches('/').to_string());
}

const MAX_RETIRED: usize = 1024;

/// Was this base URL retired? (Exact match: the URL carries the proxy's random secret.)
pub fn is_retired_base(base_url: &str) -> bool {
    retired().lock().unwrap_or_else(|e| e.into_inner()).contains(base_url.trim_end_matches('/'))
}

// ---- Build 51: the bearer never crosses loopback -------------------------------------------
//
// A p2p skwod is reached through a loopback front (`skwod_net::proxy`) in this process. The
// session token is kept HERE, in the core, per front, and set ONLY by an explicit sign-in
// ([`front_sign_in`], [`front_rotate`]) — never as a side effect of building a client. A sign-in
// hands out an opaque random credential `front-<hex>`; clients of that front hold and send ONLY
// that (`Authorization: Bearer front-<hex>`), and the front swaps it for the token on its way to
// the host. A request with no Authorization gets none; the anonymous requests (sealed-sender
// deposits) do not come this way at all since build 53 (`SealedTransport`);
// an unknown or signed-out credential is refused, not sent; the real token never exists in a client of a
// front and never crosses loopback.

/// The prefix of a front credential.
pub const FRONT_CREDENTIAL_PREFIX: &str = "front-";

#[derive(Default)]
struct FrontEntry {
    /// The port the front listens on: a base URL counts only with this exact port AND secret.
    port: u16,
    /// (credential, token) of the session signed in now; None = signed out.
    signed_in: Option<(String, String)>,
    /// SUSPECT: the app went to the background, or the listener failed — the port may be held
    /// by someone else now. Nothing at all is sent to it until a challenge proves it ours again.
    /// PER SESSION (the same object whichever secret is current — a re-key moves it along).
    suspicion: std::sync::Arc<Suspicion>,
}

/// Build 51: whether a front (a session) is SUSPECT, and the epoch of the latest suspicion. Lives
/// with the session, not with a secret: a re-key in progress cannot lose it.
#[derive(Debug, Default)]
pub struct Suspicion {
    /// How many suspicions were raised (the epoch).
    raised: std::sync::atomic::AtomicU64,
    /// The highest epoch a proof has cleared. Suspect = raised > cleared — one atomic each,
    /// nothing stored and restored.
    cleared: std::sync::atomic::AtomicU64,
}

impl Suspicion {
    /// Suspect from now on (going to the background, a listener failure). Returns the new epoch.
    pub fn raise(&self) -> u64 { self.raised.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 }
    /// The epoch now: capture it BEFORE a challenge.
    pub fn epoch(&self) -> u64 { self.raised.load(std::sync::atomic::Ordering::SeqCst) }
    pub fn is_suspect(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        self.raised.load(SeqCst) > self.cleared.load(SeqCst)
    }
    /// A proof that started at `epoch`: clears every suspicion up to it, none raised after.
    /// Returns whether the front is clear now.
    pub fn clear_if(&self, epoch: u64) -> bool {
        self.cleared.fetch_max(epoch, std::sync::atomic::Ordering::SeqCst);
        !self.is_suspect()
    }
}

fn fronts() -> &'static std::sync::Mutex<std::collections::HashMap<String, FrontEntry>> {
    static FRONTS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, FrontEntry>>> = std::sync::OnceLock::new();
    FRONTS.get_or_init(Default::default)
}

/// A front came up on `port` (keyed by its secret), with its session's [`Suspicion`]. Signed out.
pub fn register_front_with(secret: &str, port: u16, suspicion: std::sync::Arc<Suspicion>) {
    fronts().lock().unwrap_or_else(|e| e.into_inner()).insert(secret.to_string(), FrontEntry { port, signed_in: None, suspicion });
}

/// [`register_front_with`] a fresh, unsuspected session (tests, simple callers).
pub fn register_front(secret: &str, port: u16) {
    register_front_with(secret, port, std::sync::Arc::default());
}

/// The front is gone: its session goes with it.
pub fn unregister_front(secret: &str) {
    fronts().lock().unwrap_or_else(|e| e.into_inner()).remove(secret);
}

/// The front's secret, if `base_url` is the URL of a live front (`http://127.0.0.1:<port>/<secret>`).
pub fn front_secret_of(base_url: &str) -> Option<String> {
    let rest = base_url.strip_prefix("http://127.0.0.1:")?;
    let mut parts = rest.split('/');
    let port: u16 = parts.next()?.parse().ok()?;
    let secret = parts.next()?.split(['?', '#']).next()?;
    let map = fronts().lock().unwrap_or_else(|e| e.into_inner());
    (!secret.is_empty() && map.get(secret).is_some_and(|e| e.port == port)).then(|| secret.to_string())
}

/// Is `base_url` a live front?
pub fn is_front_base(base_url: &str) -> bool {
    front_secret_of(base_url).is_some()
}

/// Does `s` look like a front credential (never a token)?
pub fn is_front_credential(s: &str) -> bool {
    s.strip_prefix(FRONT_CREDENTIAL_PREFIX).is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Explicit sign-in (log in, sign up, pairing, a restored session): this front's session token
/// is `token` from now on, under a NEW credential — every earlier credential stops working.
/// Idempotent: for the token already signed in, the credential it has.
/// Returns the credential its clients use; None for an empty token or a front that is gone.
pub fn front_sign_in(secret: &str, token: &str) -> Option<String> {
    if token.is_empty() { return None }
    let mut map = fronts().lock().unwrap_or_else(|e| e.into_inner());
    let entry = map.get_mut(secret)?;
    // The same session again (overlapping binds, a ring check): nothing changes — replacing the
    // credential would cut every client that already holds it.
    if let Some((credential, current)) = &entry.signed_in {
        if ct_eq(current.as_bytes(), token.as_bytes()) { return Some(credential.clone()); }
    }
    let credential = format!("{FRONT_CREDENTIAL_PREFIX}{}", hex::encode(rand::random::<[u8; 16]>()));
    entry.signed_in = Some((credential.clone(), token.to_string()));
    Some(credential)
}

/// Build 51: the front listens again under a new secret (and maybe port). In ONE step under the
/// registry lock: the old entry goes; the new one is registered at `port`; and if — and only if —
/// the session was signed in, it is signed in again under a NEW credential (returned). A session
/// signed out before (or concurrently, as long as its sign-out took the lock first) stays signed
/// out: a re-key never re-arms it.
pub fn front_rekey(old_secret: &str, new_secret: &str, port: u16) -> Option<String> {
    let mut map = fronts().lock().unwrap_or_else(|e| e.into_inner());
    let old = map.remove(old_secret);
    // The session's suspicion goes with it: a re-key does not make a front trusted.
    let suspicion = old.as_ref().map(|e| e.suspicion.clone()).unwrap_or_else(|| {
        let s = std::sync::Arc::new(Suspicion::default());
        let _ = s.raise();   // an unknown session is never trusted
        s
    });
    let token = old.and_then(|e| e.signed_in).map(|(_, t)| t);
    let credential = token.as_ref().map(|_| format!("{FRONT_CREDENTIAL_PREFIX}{}", hex::encode(rand::random::<[u8; 16]>())));
    let signed_in = credential.clone().zip(token);
    map.insert(new_secret.to_string(), FrontEntry { port, signed_in, suspicion });
    credential
}

/// The front may not be ours right now (the app went to the background, the listener failed):
/// nothing is sent to it — pre-auth requests included — until [`front_trust`].
pub fn front_suspect(secret: &str) -> Option<()> {
    fronts().lock().unwrap_or_else(|e| e.into_inner()).get(secret).map(|e| { let _ = e.suspicion.raise(); })
}

/// The suspicion epoch now (capture it before a challenge); None for an unknown front.
pub fn front_suspect_epoch(secret: &str) -> Option<u64> {
    fronts().lock().unwrap_or_else(|e| e.into_inner()).get(secret).map(|e| e.suspicion.epoch())
}

/// A challenge proved the front ours: clear SUSPECT only if no new suspicion arose since `epoch`.
/// Unknown front: never cleared (false).
pub fn front_trust_if(secret: &str, epoch: u64) -> bool {
    fronts().lock().unwrap_or_else(|e| e.into_inner()).get(secret).is_some_and(|e| e.suspicion.clear_if(epoch))
}

/// Is the front behind `base_url` suspect (or is it a dead front)? Then send nothing to it.
pub fn is_front_suspect(base_url: &str) -> bool {
    match front_secret_of(base_url) {
        Some(secret) => fronts().lock().unwrap_or_else(|e| e.into_inner()).get(&secret).is_none_or(|e| e.suspicion.is_suspect()),
        None => looks_like_front(base_url),
    }
}

/// Build 51: how the core's own API requests reach a front's host IN PROCESS, over the member
/// connection — never through the loopback port (so passwords at log-in / sign-up, the session
/// token, and everything else the core sends stay off loopback). Set by `skwod-core`.
/// (secret, method, path, headers, body) → (status, body), or why there was none (build 65).
pub type FrontTransport = std::sync::Arc<dyn Fn(String, String, String, Vec<(String, String)>, Option<Vec<u8>>)
    -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(u16, Vec<u8>), Unanswered>> + Send>> + Send + Sync>;

fn transport() -> &'static std::sync::Mutex<Option<FrontTransport>> {
    static T: std::sync::OnceLock<std::sync::Mutex<Option<FrontTransport>>> = std::sync::OnceLock::new();
    T.get_or_init(Default::default)
}

/// Install the in-process transport for fronts (once).
pub fn set_front_transport(t: FrontTransport) {
    let mut slot = transport().lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() { *slot = Some(t); }
}

/// Build 53: how the ANONYMOUS requests of a front's clients ([`ApiClient::anonymous`]) reach its
/// host: over a throwaway connection of their own — a fresh endpoint with a new random key —
/// never the member connection the signed-in requests use. Same shape as [`FrontTransport`];
/// set by `skwod-core`. Without it nothing anonymous is sent to a front (fail closed).
pub type SealedTransport = FrontTransport;

fn sealed_transport() -> &'static std::sync::Mutex<Option<SealedTransport>> {
    static T: std::sync::OnceLock<std::sync::Mutex<Option<SealedTransport>>> = std::sync::OnceLock::new();
    T.get_or_init(Default::default)
}

/// Install the in-process transport for anonymous requests to fronts (once).
pub fn set_sealed_transport(t: SealedTransport) {
    let mut slot = sealed_transport().lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() { *slot = Some(t); }
}

/// Build 53 (review M2): end the current anonymous window of a front's host — the next anonymous
/// request goes over a NEW throwaway (requests still on the old one finish there). Set by
/// `skwod-core`; keyed by the front's secret.
pub type SealedEnd = std::sync::Arc<dyn Fn(String) + Send + Sync>;

fn sealed_end() -> &'static std::sync::Mutex<Option<SealedEnd>> {
    static T: std::sync::OnceLock<std::sync::Mutex<Option<SealedEnd>>> = std::sync::OnceLock::new();
    T.get_or_init(Default::default)
}

/// Install the hook that ends an anonymous window (once).
pub fn set_sealed_end(t: SealedEnd) {
    let mut slot = sealed_end().lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() { *slot = Some(t); }
}

/// The longest an anonymous request may take, end to end (build 53, review M1): a host that
/// accepts and then never answers holds nothing for longer.
pub const SEALED_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Where an anonymous request goes, decided ONCE before its pause (review L1): a front that goes
/// away during the pause must not turn it into a plain HTTP request to the front's URL.
enum SealedRoute {
    Front(String, SealedTransport),
    Direct,
}

/// The longest random pause before an anonymous request, in milliseconds (build 53): a deposit
/// does not leave at a fixed interval after the signed-in request that preceded it.
pub const SEALED_JITTER_MS: u64 = 200;

/// The front is suspect: refused here, NOT sent (build 65: typed).
fn being_checked() -> ClientError {
    ClientError::NotSent { why: Unsent::Checking, detail: "the connection to the host is being checked; try again".into() }
}

/// A transport's "no answer" as the client's error: typed, in the core's own words.
fn unanswered(e: Unanswered, not_sent: &str, no_answer: &str) -> ClientError {
    match e {
        Unanswered::NotSent(why) => ClientError::NotSent { why, detail: not_sent.into() },
        Unanswered::NoAnswer => ClientError::NoAnswer(no_answer.into()),
    }
}

/// A failed HTTP request (https, or a plain loopback host) as the client's error. Typed only
/// where reqwest knows: a failed connect sent nothing; a timeout may have been sent.
fn sent_error(e: reqwest::Error) -> ClientError {
    if e.is_connect() {
        ClientError::NotSent { why: Unsent::Undialed, detail: e.to_string() }
    } else if e.is_timeout() {
        ClientError::NoAnswer(e.to_string())
    } else {
        ClientError::Transport(e.to_string())
    }
}

/// An answer from a front's host: `(status, body)` into the client's result.
fn front_answer(status: u16, out: Vec<u8>) -> Result<Value, ClientError> {
    let text = String::from_utf8(out).map_err(|_| ClientError::Shape)?;
    if !(200..300).contains(&status) {
        // (A front's host answers in process with a status and a body: no headers.)
        return Err(ClientError::Status { status, body: text, retry_after: None });
    }
    if text.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(|_| ClientError::Shape)
}

/// The longest wait a `Retry-After` is taken at: a day. A server (or anyone in the middle) can
/// slow this client down with it, never stop it.
pub const MAX_RETRY_AFTER_S: u64 = 24 * 60 * 60;

/// The seconds a `Retry-After` header asks for. Only the delta-seconds form is read; an HTTP
/// date (or anything else) counts as no header, and the caller's own backoff applies.
pub fn retry_after_of(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let v = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim();
    v.parse::<u64>().ok().map(|s| s.min(MAX_RETRY_AFTER_S))
}

/// An HTTP answer into the client's result (body capped at [`MAX_RESPONSE`]).
async fn answer(res: reqwest::Response) -> Result<Value, ClientError> {
    let status = res.status();
    let retry_after = retry_after_of(res.headers());
    // Fast reject: if the server advertises a Content-Length over the cap, don't even buffer it.
    if res.content_length().is_some_and(|len| len > MAX_RESPONSE as u64) {
        return Err(ClientError::Transport("response body exceeds maximum size".into()));
    }
    let text = read_body_capped(res, MAX_RESPONSE).await?;
    if !status.is_success() {
        return Err(ClientError::Status { status: status.as_u16(), body: text, retry_after });
    }
    if text.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(|_| ClientError::Shape)
}

/// Does `base_url` have the shape of a front URL (`http://127.0.0.1:<port>/<32 hex>`)? Then it
/// is either a live front or a dead one — and nothing is sent to a dead one.
pub fn looks_like_front(base_url: &str) -> bool {
    let Some(rest) = base_url.strip_prefix("http://127.0.0.1:") else { return false };
    let mut parts = rest.split('/');
    let port_ok = parts.next().is_some_and(|p| p.parse::<u16>().is_ok());
    let seg = parts.next().map(|s| s.split(['?', '#']).next().unwrap_or("")).unwrap_or("");
    port_ok && seg.len() == 32 && seg.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The token was rotated: the session behind `credential` has `token` now. Refused (false) when
/// that credential is not the one signed in — after a sign-out nothing can set a token again
/// except an explicit [`front_sign_in`].
pub fn front_rotate(secret: &str, credential: &str, token: &str) -> bool {
    if token.is_empty() { return false }
    let mut map = fronts().lock().unwrap_or_else(|e| e.into_inner());
    match map.get_mut(secret).and_then(|e| e.signed_in.as_mut()) {
        Some((c, t)) if c == credential => { *t = token.to_string(); true }
        _ => false,
    }
}

/// Signed out: the front injects nothing for any credential, until an explicit sign-in.
pub fn front_sign_out(secret: &str) {
    if let Some(e) = fronts().lock().unwrap_or_else(|e| e.into_inner()).get_mut(secret) {
        e.signed_in = None;
    }
}

/// Signed out, but only if `credential` is the one signed in now (a stale caller clears nothing).
pub fn front_sign_out_credential(secret: &str, credential: &str) -> bool {
    front_sign_out_if(secret, |c, _| ct_eq(c.as_bytes(), credential.as_bytes()))
}

/// Signed out, but only if `token` is the one signed in now.
pub fn front_sign_out_token(secret: &str, token: &str) -> bool {
    front_sign_out_if(secret, |_, t| ct_eq(t.as_bytes(), token.as_bytes()))
}

fn front_sign_out_if(secret: &str, matches: impl Fn(&str, &str) -> bool) -> bool {
    let mut map = fronts().lock().unwrap_or_else(|e| e.into_inner());
    let Some(e) = map.get_mut(secret) else { return false };
    let hit = e.signed_in.as_ref().is_some_and(|(c, t)| matches(c, t));
    if hit { e.signed_in = None; }
    hit
}

/// What the front injects for `credential`: the token of the session signed in under it, else
/// nothing.
pub fn front_token_for(secret: &str, credential: &str) -> Option<String> {
    let map = fronts().lock().unwrap_or_else(|e| e.into_inner());
    match map.get(secret).and_then(|e| e.signed_in.as_ref()) {
        // Constant time: how much of a guessed credential matched says nothing (review L6).
        Some((c, t)) if ct_eq(c.as_bytes(), credential.as_bytes()) => Some(t.clone()),
        _ => None,
    }
}

/// Equal, in time independent of where the inputs first differ (lengths are not secret: every
/// credential has the same shape).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) { diff |= x ^ y; }
    std::hint::black_box(diff) == 0
}

/// The token signed in on this front now (in-process uses: logout, push unregister, proofs).
pub fn front_current_token(secret: &str) -> Option<String> {
    fronts().lock().unwrap_or_else(|e| e.into_inner()).get(secret).and_then(|e| e.signed_in.as_ref()).map(|(_, t)| t.clone())
}

impl ApiClient {
    /// What goes in the Authorization header. A client of a front holds only its credential;
    /// once the front is gone it sends nothing at all (fail closed).
    fn wire_token<'a>(&self, token: &'a str) -> Result<&'a str, ClientError> {
        if is_front_credential(token) && !is_front_base(&self.base) {
            return Err(ClientError::Transport("this connection to the host was closed; reconnecting".into()));
        }
        if is_front_credential(token) && self.real_token().is_none() { return Err(ClientError::StaleCredential); }
        Ok(token)
    }

    /// Is the session behind this client over? Only the host can say so, only about the token
    /// this client stands for NOW (checked again after each answer: a rotation or another sign-in
    /// meanwhile makes the answer about something else), and only twice.
    pub async fn session_check(&self) -> SessionCheck {
        let Some(token) = self.real_token() else { return SessionCheck::Unknown };
        for attempt in 0..2 {
            if attempt > 0 { tokio::time::sleep(std::time::Duration::from_millis(300)).await; }
            match self.get("/api/auth/me").await {
                Ok(_) => return SessionCheck::Valid,
                Err(ClientError::Status { status: 401, .. }) if self.real_token().as_deref() == Some(token.as_str()) => {}
                Err(_) => return SessionCheck::Unknown,
            }
        }
        SessionCheck::Ended
    }

    /// Fail closed: nothing — with or without a credential — goes to a loopback URL that has a
    /// front's shape but is not a live front (a front that moved, or one that is gone).
    fn dead_front(&self) -> Result<(), ClientError> {
        if looks_like_front(&self.base) && !is_front_base(&self.base) {
            return Err(ClientError::Transport("this connection to the host was closed; reconnecting".into()));
        }
        Ok(())
    }

    /// The session token behind this client, for in-process use only (proofs that hash it):
    /// a front client's credential is resolved through the front, never stored here.
    pub fn real_token(&self) -> Option<String> {
        let t = self.token.as_deref()?;
        if is_front_credential(t) {
            let secret = front_secret_of(&self.base)?;
            return front_token_for(&secret, t);
        }
        Some(t.to_string())
    }

    /// A session token that was just handed out (pairing): on a front it is signed in there —
    /// an explicit sign-in — and the client keeps only the credential; elsewhere it is kept.
    pub fn signed_in(self, token: &str) -> Self {
        match front_secret_of(&self.base) {
            Some(secret) => match front_sign_in(&secret, token) {
                Some(credential) => self.with_token(credential),
                None => Self { token: None, ..self },
            },
            None => self.with_token(token.to_string()),
        }
    }

    pub fn new(base_url: impl Into<String>) -> Self {
        // connect + idle-read timeouts, NOT a total-request timeout: a request to a dead address
        // must fail fast (the moved-skwod recovery path counts failures — a hung request means the
        // beacon lookup never triggers), but a slow, still-flowing blob download must not be cut off.
        let http = crate::outbound::http()
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| crate::outbound::http().build().expect("an HTTP client with only its TLS setup builds"));
        Self { http, base: base_url.into().trim_end_matches('/').to_string(), token: None, sealed: false, sent: Default::default(), windows: Default::default() }
    }

    /// The credential this client presents. Empty: none. Decided here, once: a client of a front
    /// accepts only a front credential (`front_sign_in` hands them out) and never stores a real
    /// token — a real token given for a front is dropped (no auth: fail closed). Building a
    /// client never changes what any front injects.
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        self.token = if token.is_empty() {
            None
        } else if looks_like_front(&self.base) {
            // A live front takes only its credential; a dead one takes nothing.
            (is_front_base(&self.base) && is_front_credential(&token)).then_some(token)
        } else if is_front_base(&self.base) {
            is_front_credential(&token).then_some(token)
        } else {
            Some(token)
        };
        // A client that presents a session is never the anonymous one.
        if self.token.is_some() { self.sealed = false; }
        self
    }

    /// A credential-less sibling of this client for the **anonymous requests** (sealed-sender
    /// deposits, the trust root, the session-less pair request and its claims). Build 53: it
    /// never shares a connection with a signed-in request, nor with an earlier anonymous one
    /// outside its batch — over https every request is made by an HTTP client of its own (no
    /// pooled keep-alive, no TLS session to resume, no cookies); through a p2p front it goes over
    /// a THROWAWAY member (a fresh endpoint with a new random key, `skwod-core`'s
    /// [`SealedTransport`]) and never over the device's member connection. It carries no
    /// Authorization, no build header and no extra header at all (SECURITY.md, Metadata).
    pub fn anonymous(&self) -> Self {
        Self { sealed: true, ..Self::new(self.base.clone()) }
    }

    /// A credential-less client of the same base for a session that is about to be signed in
    /// (pairing): an ordinary client, not the anonymous one.
    pub fn unsigned(&self) -> Self {
        Self::new(self.base.clone())
    }

    /// Build 53 (review M2): end the anonymous window — this client's next anonymous request goes
    /// over a new throwaway endpoint, not the one an earlier request of the window used. A flow
    /// calls it when a signed-in request sat between two of its anonymous ones (otherwise one
    /// node id would join them). Over https each anonymous request has a connection of its own
    /// already: nothing to end there.
    pub fn end_anonymous_window(&self) {
        if !self.sealed { return }
        self.windows.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(secret) = front_secret_of(&self.base) {
            let hook = sealed_end().lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(end) = hook { end(secret); }
        }
    }

    /// Requests made so far by the signed-in side of this client (and its clones).
    pub fn requests_sent(&self) -> u64 {
        self.sent.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Tests: anonymous windows this client (and its clones) ended.
    #[doc(hidden)]
    pub fn windows_ended_for_test(&self) -> u64 {
        self.windows.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Is this the anonymous client ([`ApiClient::anonymous`])?
    pub fn is_anonymous(&self) -> bool {
        self.sealed
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// A request carrying a device proof header (account-security operations; see the engine).
    pub async fn signed(&self, method: reqwest::Method, path: &str, body: Option<Value>, proof: &str) -> Result<Value, ClientError> {
        self.request_with(method, path, body, Some(proof)).await
    }

    /// [`ApiClient::signed`] with one more header (the rotation key of a password change).
    pub async fn signed_with_header(&self, method: reqwest::Method, path: &str, body: Option<Value>, proof: &str, name: &'static str, value: &str) -> Result<Value, ClientError> {
        let mut headers = proof_headers(proof);
        headers.push((name, value));
        self.request_headers(method, path, body, &headers).await
    }

    async fn request(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value, ClientError> {
        self.request_with(method, path, body, None).await
    }

    /// `GET` with one extra request header (the install secret a granted backup request is
    /// fetched with; see `Engine::fetch_key_backup`).
    pub async fn get_with_header(&self, path: &str, name: &'static str, value: &str) -> Result<Value, ClientError> {
        self.request_headers(reqwest::Method::GET, path, None, &[(name, value)]).await
    }

    /// `POST` with one extra request header (the key a rotation is asked for with).
    pub async fn post_with_header(&self, path: &str, body: Value, name: &'static str, value: &str) -> Result<Value, ClientError> {
        self.request_headers(reqwest::Method::POST, path, Some(body), &[(name, value)]).await
    }

    async fn request_with(&self, method: reqwest::Method, path: &str, body: Option<Value>, proof: Option<&str>) -> Result<Value, ClientError> {
        match proof {
            Some(p) => self.request_headers(method, path, body, &proof_headers(p)).await,
            None => self.request_headers(method, path, body, &[]).await,
        }
    }

    #[doc(hidden)]
    pub fn _proof_headers_for_test(proof: &str) -> Vec<(&'static str, String)> {
        proof_headers(proof).into_iter().map(|(n, v)| (n, v.to_string())).collect()
    }

    async fn request_headers(&self, method: reqwest::Method, path: &str, body: Option<Value>, headers: &[(&'static str, &str)]) -> Result<Value, ClientError> {
        if is_retired_base(&self.base) {
            return Err(ClientError::Transport("this connection to the host was closed; reconnecting".into()));
        }
        self.dead_front()?;
        if is_insecure_remote(&self.base) {
            return Err(ClientError::Transport(
                "refusing to send credentials over plaintext http to a remote host (use https)".into(),
            ));
        }
        if is_front_suspect(&self.base) {
            return Err(being_checked());
        }
        if self.sealed {
            return self.sealed_request(method, path, body, headers).await;
        }
        self.sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(secret) = front_secret_of(&self.base) {
            return self.via_front(secret, method, path, body, headers).await;
        }
        let mut req = self.http.request(method, format!("{}{path}", self.base));
        if let Some(t) = &self.token {
            // Never on the credential-less sealed-sender client: that path says nothing about us.
            req = req.bearer_auth(self.wire_token(t)?).header(BUILD_HEADER, CLIENT_BUILD);
        }
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        answer(req.send().await.map_err(sent_error)?).await
    }

    /// Build 53: an anonymous request. Nothing of the session goes with it — no token (there is
    /// none), no build header, and no extra header (a device proof, a rotation key or an install
    /// secret on this path would name the device: refused here, not sent). After a short random
    /// pause (so it does not follow a signed-in request at a fixed interval), through a p2p front
    /// it goes over the [`SealedTransport`] — a throwaway member, never the session's — and
    /// anywhere else over a connection of its own.
    async fn sealed_request(&self, method: reqwest::Method, path: &str, body: Option<Value>, headers: &[(&'static str, &str)]) -> Result<Value, ClientError> {
        if self.token.is_some() || !headers.is_empty() {
            return Err(ClientError::Transport("an anonymous request carries nothing of the session".into()));
        }
        let route = self.sealed_route()?;
        let pause = rand::random::<u64>() % (SEALED_JITTER_MS + 1);
        tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
        self.sealed_send(route, method, path, body).await
    }

    /// The way an anonymous request takes, decided before its pause. Fail closed: a base with a
    /// front's shape goes only over that front's [`SealedTransport`]; without one (a front that
    /// is gone, no transport installed) it is an error and never a plain HTTP request.
    fn sealed_route(&self) -> Result<SealedRoute, ClientError> {
        if let Some(secret) = front_secret_of(&self.base) {
            // Never over the member connection the signed-in requests use.
            return match sealed_transport().lock().unwrap_or_else(|e| e.into_inner()).clone() {
                Some(t) => Ok(SealedRoute::Front(secret, t)),
                None => Err(ClientError::Transport("no anonymous connection to the host".into())),
            };
        }
        if looks_like_front(&self.base) {
            return Err(ClientError::Transport("this connection to the host was closed; reconnecting".into()));
        }
        Ok(SealedRoute::Direct)
    }

    async fn sealed_send(&self, route: SealedRoute, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value, ClientError> {
        if let SealedRoute::Front(secret, t) = route {
            let mut hs = Vec::new();
            let bytes = match body {
                Some(b) => { hs.push(("content-type".to_string(), "application/json".to_string())); Some(serde_json::to_vec(&b).map_err(|_| ClientError::Shape)?) }
                None => None,
            };
            // (The same words either way, as before build 65; what happened is in the type.)
            let (status, out) = t(secret, method.as_str().to_string(), path.to_string(), hs, bytes).await
                .map_err(|e| unanswered(e, "the host could not be reached anonymously", "the host could not be reached anonymously"))?;
            return front_answer(status, out);
        }
        // An HTTP client for this one request: its connection is not pooled (it closes after the
        // answer), it has no TLS session cache shared with anything, and it keeps no cookies.
        let http = crate::outbound::http()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(SEALED_REQUEST_TIMEOUT)
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let mut req = http.request(method, format!("{}{path}", self.base));
        if let Some(b) = body {
            req = req.json(&b);
        }
        answer(req.send().await.map_err(sent_error)?).await
    }

    /// A JSON request to a front's host, in process over the member connection (never the
    /// loopback port). A credential is resolved to the token HERE (the front's rule: only the
    /// signed-in credential; any other is refused, not sent); no credential, no Authorization
    /// (sealed sender stays anonymous).
    async fn via_front(&self, secret: String, method: reqwest::Method, path: &str, body: Option<Value>, headers: &[(&'static str, &str)]) -> Result<Value, ClientError> {
        let Some(t) = transport().lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return Err(ClientError::Transport("no connection to the host".into()));
        };
        let mut hs: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        if let Some(cred) = &self.token {
            hs.push((BUILD_HEADER.to_string(), CLIENT_BUILD.to_string()));
            // A credential that stands for nothing (any more) is refused HERE: sent without an
            // Authorization the host would answer 401, and that reads as "session ended".
            let token = front_token_for(&secret, cred).ok_or(ClientError::StaleCredential)?;
            hs.push(("authorization".into(), format!("Bearer {token}")));
        }
        let bytes = match body {
            Some(b) => { hs.push(("content-type".into(), "application/json".into())); Some(serde_json::to_vec(&b).map_err(|_| ClientError::Shape)?) }
            None => None,
        };
        let (status, out) = t(secret, method.as_str().to_string(), path.to_string(), hs, bytes).await
            // (The words of before build 65 either way — the apps' sentences key on them; what
            // happened is in the type.)
            .map_err(|e| unanswered(e, "the host did not answer", "the host did not answer"))?;
        front_answer(status, out)
    }

    fn guarded(&self, method: reqwest::Method, path: &str) -> Result<reqwest::RequestBuilder, ClientError> {
        if self.sealed {
            // Blob transfers are a session's: never on the anonymous client.
            return Err(ClientError::Transport("an anonymous request carries nothing of the session".into()));
        }
        self.sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if is_front_suspect(&self.base) {
            return Err(being_checked());
        }
        if is_retired_base(&self.base) {
            return Err(ClientError::Transport("this connection to the host was closed; reconnecting".into()));
        }
        self.dead_front()?;
        if is_insecure_remote(&self.base) {
            return Err(ClientError::Transport("refusing to send credentials over plaintext http to a remote host (use https)".into()));
        }
        let mut req = self.http.request(method, format!("{}{path}", self.base));
        if let Some(t) = &self.token {
            req = req.bearer_auth(self.wire_token(t)?).header(BUILD_HEADER, CLIENT_BUILD);
        }
        Ok(req)
    }

    /// How many bytes of blob `blob_id` the server holds, and whether it is complete
    /// (`GET /api/blobs/:id/offset`). `Status { 404 }` when the blob is gone.
    pub async fn blob_offset(&self, blob_id: &str) -> Result<(u64, bool), ClientError> {
        if !valid_blob_id(blob_id) {
            return Err(ClientError::Shape); // never interpolated into a path
        }
        let res = self.guarded(reqwest::Method::GET, &format!("/api/blobs/{blob_id}/offset"))?.send().await.map_err(|e| ClientError::Transport(e.to_string()))?;
        let status = res.status();
        let header = |name: &str| res.headers().get(name).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
        if !status.is_success() {
            let retry_after = retry_after_of(res.headers());
            return Err(ClientError::Status { status: status.as_u16(), body: read_body_capped(res, MAX_RESPONSE).await.unwrap_or_default(), retry_after });
        }
        Ok((header("upload-offset").ok_or(ClientError::Shape)?, header("upload-complete") == Some(1)))
    }

    /// Upload one chunk of a blob at `offset` (`PATCH /api/blobs/:id`).
    pub async fn blob_chunk(&self, blob_id: &str, offset: u64, chunk: Vec<u8>) -> Result<ChunkOutcome, ClientError> {
        if !valid_blob_id(blob_id) {
            return Err(ClientError::Shape);
        }
        let res = self
            .guarded(reqwest::Method::PATCH, &format!("/api/blobs/{blob_id}"))?
            .header("upload-offset", offset)
            .header("content-type", "application/offset+octet-stream")
            .body(chunk)
            .send()
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let status = res.status();
        let header = |name: &str| res.headers().get(name).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
        match (status.as_u16(), header("upload-offset")) {
            (204 | 200, Some(offset)) => Ok(ChunkOutcome::Accepted { offset, complete: header("upload-complete") == Some(1) }),
            // The resume answer: a 409 that names where the server actually is.
            (409, Some(offset)) => Ok(ChunkOutcome::Mismatch { offset }),
            _ => {
                let retry_after = retry_after_of(res.headers());
                Err(ClientError::Status { status: status.as_u16(), body: read_body_capped(res, MAX_RESPONSE).await.unwrap_or_default(), retry_after })
            }
        }
    }

    /// Download a blob over the signed-in session (`GET /api/blobs/:id`): one this ACCOUNT
    /// uploaded (a history transfer between our own devices). Refused unless the body is
    /// exactly `expected` bytes; never reads more than that.
    pub async fn blob_get(&self, blob_id: &str, expected: u64) -> Result<Vec<u8>, ClientError> {
        if !valid_blob_id(blob_id) {
            return Err(ClientError::Shape);
        }
        let mut res = self.guarded(reqwest::Method::GET, &format!("/api/blobs/{blob_id}"))?.send().await.map_err(|e| ClientError::Transport(e.to_string()))?;
        let status = res.status();
        if !status.is_success() {
            let retry_after = retry_after_of(res.headers());
            return Err(ClientError::Status { status: status.as_u16(), body: read_body_capped(res, 4096).await.unwrap_or_default(), retry_after });
        }
        let cap = usize::try_from(expected).map_err(|_| ClientError::Shape)?;
        if res.content_length().is_some_and(|n| n != expected) {
            return Err(ClientError::Shape);
        }
        let mut buf: Vec<u8> = Vec::with_capacity(cap.min(16 * 1024 * 1024 + 4096));
        while let Some(chunk) = res.chunk().await.map_err(|e| ClientError::Transport(e.to_string()))? {
            if buf.len() + chunk.len() > cap {
                return Err(ClientError::Shape);
            }
            buf.extend_from_slice(&chunk);
        }
        if buf.len() != cap {
            return Err(ClientError::Shape);
        }
        Ok(buf)
    }

    /// Delete a blob this account uploaded (`DELETE /api/blobs/:id`).
    pub async fn blob_delete(&self, blob_id: &str) -> Result<(), ClientError> {
        if !valid_blob_id(blob_id) {
            return Err(ClientError::Shape);
        }
        self.delete(&format!("/api/blobs/{blob_id}")).await.map(|_| ())
    }

    pub async fn get(&self, path: &str) -> Result<Value, ClientError> {
        self.request(reqwest::Method::GET, path, None).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Result<Value, ClientError> {
        self.request(reqwest::Method::POST, path, Some(body)).await
    }

    pub async fn patch(&self, path: &str, body: Value) -> Result<Value, ClientError> {
        self.request(reqwest::Method::PATCH, path, Some(body)).await
    }

    pub async fn delete(&self, path: &str) -> Result<Value, ClientError> {
        self.request(reqwest::Method::DELETE, path, None).await
    }

    pub async fn put(&self, path: &str, body: Value) -> Result<Value, ClientError> {
        self.request(reqwest::Method::PUT, path, Some(body)).await
    }

    // ---- typed conveniences used by the engine/tests ----

    pub async fn signup(&self, username: &str, password: &str) -> Result<Session, ClientError> {
        self.signup_with_code(username, password, None).await
    }

    /// Sign up, optionally presenting a join code (required by initialized self-hosted instances).
    pub async fn signup_with_code(
        &self,
        username: &str,
        password: &str,
        join_code: Option<&str>,
    ) -> Result<Session, ClientError> {
        let mut body = json!({ "username": username, "password": password });
        if let Some(code) = join_code {
            body["join_code"] = json!(code);
        }
        let v = self.post("/api/auth/signup", body).await?;
        Session::from_value(&v)
    }

    pub async fn login(&self, username: &str, password: &str) -> Result<Session, ClientError> {
        let v = self.post("/api/auth/login", json!({ "username": username, "password": password })).await?;
        Session::from_value(&v)
    }

    /// POST an opaque ciphertext envelope to a channel; returns (message_id, created_at).
    pub async fn send_channel_message(&self, channel_id: &str, ciphertext_b64: &str) -> Result<(String, i64), ClientError> {
        // Every current build names the message itself (a server refuses a send without an id:
        // that is how it recognises builds 41/42).
        let message_id = skwod_crypto::new_distribution_id().to_string();
        let v = self.post(&format!("/api/channels/{channel_id}/messages"), json!({ "ciphertext": ciphertext_b64, "message_id": message_id })).await?;
        Ok((
            v["message_id"].as_str().ok_or(ClientError::Shape)?.to_string(),
            v["created_at"].as_i64().ok_or(ClientError::Shape)?,
        ))
    }

    /// Backfill channel messages older than `before` (ms); pass i64::MAX for the newest page.
    pub async fn channel_messages(&self, channel_id: &str, before: i64, limit: usize) -> Result<Vec<Value>, ClientError> {
        let v = self.get(&format!("/api/channels/{channel_id}/messages?before={before}&limit={limit}")).await?;
        Ok(v["messages"].as_array().cloned().unwrap_or_default())
    }
}

/// A logged-in session.
#[derive(Debug, Clone)]
pub struct Session {
    pub user_id: String,
    pub token: String,
    pub expires_at: i64,
}

impl Session {
    fn from_value(v: &Value) -> Result<Self, ClientError> {
        Ok(Self {
            user_id: v["user_id"].as_str().ok_or(ClientError::Shape)?.to_string(),
            token: v["token"].as_str().ok_or(ClientError::Shape)?.to_string(),
            expires_at: v["expires_at"].as_i64().ok_or(ClientError::Shape)?,
        })
    }
}

/// Deserialize a REST array field (e.g. `body["messages"]`) into typed rows.
pub fn parse_list<T: DeserializeOwned>(v: &Value, field: &str) -> Result<Vec<T>, ClientError> {
    let arr = v[field].as_array().ok_or(ClientError::Shape)?;
    arr.iter().map(|item| serde_json::from_value(item.clone()).map_err(|_| ClientError::Shape)).collect()
}

#[cfg(test)]
mod redirect_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Accept connections on `listener`; record each request (head and body); answer `reply`.
    fn serve(listener: tokio::net::TcpListener, reply: String, seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let (seen, reply) = (seen.clone(), reply.clone());
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    let mut buf = vec![0u8; 8192];
                    // Read until the body that content-length announces is in, or the peer stops.
                    loop {
                        let n = match tokio::time::timeout(std::time::Duration::from_millis(300), tcp.read(&mut buf)).await {
                            Ok(Ok(n)) if n > 0 => n,
                            _ => break,
                        };
                        got.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&got).to_lowercase();
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let want = head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
                            if body.len() >= want {
                                break;
                            }
                        }
                    }
                    seen.lock().unwrap().push(String::from_utf8_lossy(&got).to_string());
                    let _ = tcp.write_all(reply.as_bytes()).await;
                });
            }
        });
    }

    /// Audit 2026-12-03 (D19): the plaintext check is made on the base URL, and reqwest follows
    /// redirects by default — a `307` from whatever answers at the base sent the request on to
    /// the `Location` it named (an `http://` remote included), past that check.
    /// No redirect is followed now: the request reaches the base only, and the `307` is an error.
    #[tokio::test]
    async fn a_redirect_is_never_followed_so_nothing_reaches_its_target() {
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target_seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        serve(target, "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}".into(), target_seen.clone());

        let base = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_port = base.local_addr().unwrap().port();
        let base_seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let moved = format!("HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:{target_port}/sink\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        serve(base, moved, base_seen.clone());

        let client = ApiClient::new(format!("http://127.0.0.1:{base_port}"));
        let answer = client.post("/api/auth/login", serde_json::json!({ "username": "alice", "password": "correct horse battery" })).await;
        assert!(answer.is_err(), "a 307 is not an answer: {answer:?}");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(base_seen.lock().unwrap().len(), 1, "the base got the request");
        let at_target = target_seen.lock().unwrap().clone();
        assert!(at_target.is_empty(), "the redirect target received: {at_target:?}");
    }
}

#[cfg(test)]
mod retired_base_tests {
    use super::*;

    /// Build 51: once a session's loopback proxy is closed, a client still holding its URL never
    /// sends to that port again — another process may be listening there by then.
    #[tokio::test]
    async fn a_retired_loopback_url_gets_no_request_and_no_token() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                use tokio::io::AsyncWriteExt;
                let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}").await;
            }
        });
        let base = format!("http://127.0.0.1:{port}/{}", "a".repeat(32));
        let client = ApiClient::new(base.clone()).with_token("secret-token");
        retire_base(&format!("{base}/"));
        assert!(is_retired_base(&base));
        let err = client.request(reqwest::Method::GET, "/api/auth/me", None).await.unwrap_err();
        assert!(matches!(err, ClientError::Transport(_)), "{err:?}");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0, "nothing reached the port");
        assert!(!is_retired_base(&format!("http://127.0.0.1:{port}/{}", "b".repeat(32))), "only that exact URL");
    }
}

#[cfg(test)]
mod front_tests {
    use super::*;

    /// A stand-in front: records the head of every request it gets, answers 200 {}.
    async fn recorder() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = heads.clone();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 8192];
                    let n = tcp.read(&mut buf).await.unwrap_or(0);
                    seen.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).to_lowercase());
                    let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}").await;
                });
            }
        });
        (port, heads)
    }

    fn front(port: u16) -> (String, String) {
        let secret = hex::encode(rand::random::<[u8; 16]>());
        register_front(&secret, port);
        (secret.clone(), format!("http://127.0.0.1:{port}/{secret}"))
    }

    /// What a test transport recorded: (secret, headers) of every in-process request.
    type Recorded = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<(String, String)>)>>>;
    /// Each test's own log, keyed by its front's secret.
    type Logs = std::sync::Mutex<std::collections::HashMap<String, Recorded>>;

    /// The transports are process globals installed once, and the tests run in parallel: so each
    /// test gets a log of its OWN (keyed by its front's random secret), and the one installed
    /// transport writes a request only into the log of the front it went to. No test ever sees
    /// another's requests (a shared log let a parallel test's deposit land between a count and
    /// its assert — the client::front_tests flake).
    fn front_logs() -> &'static Logs {
        static LOGS: std::sync::OnceLock<Logs> = std::sync::OnceLock::new();
        LOGS.get_or_init(Default::default)
    }

    fn sealed_logs() -> &'static Logs {
        static LOGS: std::sync::OnceLock<Logs> = std::sync::OnceLock::new();
        LOGS.get_or_init(Default::default)
    }

    fn log_of(logs: &'static Logs, secret: &str) -> Recorded {
        logs.lock().unwrap_or_else(|e| e.into_inner()).entry(secret.to_string()).or_default().clone()
    }

    /// Record into the log of `secret`'s test (a front no test asked about: not recorded).
    fn record(logs: &'static Logs, secret: String, headers: Vec<(String, String)>) {
        let log = logs.lock().unwrap_or_else(|e| e.into_inner()).get(&secret).cloned();
        if let Some(log) = log { log.lock().unwrap_or_else(|e| e.into_inner()).push((secret, headers)); }
    }

    /// Install both test transports (once per process). The front one answers 200 {}; the
    /// anonymous one (build 53) gives a path ending in `/unreachable` no answer (a throwaway that
    /// could not be dialed).
    fn install_transports() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            set_front_transport(std::sync::Arc::new(|secret, _m, _p, headers, _b| {
                record(front_logs(), secret, headers);
                Box::pin(async { Ok((200u16, b"{}".to_vec())) })
            }));
            set_sealed_transport(std::sync::Arc::new(|secret, _m, path, headers, _b| {
                record(sealed_logs(), secret, headers);
                Box::pin(async move {
                    if path.ends_with("/unreachable") { Err(Unanswered::NotSent(Unsent::Undialed)) }
                    else if path.ends_with("/silent") { Err(Unanswered::NoAnswer) }
                    else { Ok((200u16, b"{}".to_vec())) }
                })
            }));
        });
    }

    /// This test's log of the in-process requests to the front `secret`.
    fn recorded(secret: &str) -> Recorded {
        install_transports();
        log_of(front_logs(), secret)
    }

    /// This test's log of the anonymous requests to the front `secret`.
    fn sealed_recorded(secret: &str) -> Recorded {
        install_transports();
        log_of(sealed_logs(), secret)
    }

    fn auth_of(log: &[(String, Vec<(String, String)>)], secret: &str) -> Vec<Option<String>> {
        log.iter().filter(|(s, _)| s == secret)
            .map(|(_, h)| h.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.clone())).collect()
    }

    /// Build 51 (B + review H2): the core's requests to a front go IN PROCESS (never to the
    /// loopback port — the recorder listening there gets nothing); a credential becomes the token
    /// there; a sealed-sender deposit carries no Authorization at all — and (build 53) does not
    /// take the session's way to the host either, but the anonymous one.
    #[tokio::test]
    async fn the_token_never_crosses_loopback_and_sealed_sender_stays_anonymous() {
        let (port, heads) = recorder().await;
        let (secret, base) = front(port);
        let log = recorded(&secret);
        let sealed_log = sealed_recorded(&secret);
        let credential = front_sign_in(&secret, "real-session-token").unwrap();
        let client = ApiClient::new(base.clone()).with_token(credential.clone());
        assert_eq!(client.real_token().as_deref(), Some("real-session-token"), "resolved in process");
        client.request(reqwest::Method::GET, "/api/auth/me", None).await.unwrap();
        client.anonymous().request(reqwest::Method::POST, "/api/sealed/deposit", Some(serde_json::json!({}))).await.unwrap();
        let auths = auth_of(&log.lock().unwrap(), &secret);
        assert_eq!(auths, vec![Some("Bearer real-session-token".to_string())], "the deposit did not take the session's way");
        let sealed: Vec<Vec<(String, String)>> = sealed_log.lock().unwrap().iter().filter(|(s, _)| *s == secret).map(|(_, h)| h.clone()).collect();
        assert_eq!(sealed, vec![vec![("content-type".to_string(), "application/json".to_string())]], "the deposit carries nothing but its content type");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(heads.lock().unwrap().is_empty(), "nothing went to the loopback port");
        unregister_front(&secret);
    }

    /// Build 53: an anonymous request whose own way to the host failed is NOT sent the session's
    /// way instead; one that would carry anything of the session (a device proof, a rotation key)
    /// is refused before it is sent; blob transfers are never anonymous; and a client that is
    /// given a session is not the anonymous one any more.
    #[tokio::test]
    async fn an_anonymous_request_fails_closed() {
        let (secret, base) = front(4996);
        let log = recorded(&secret);
        let sealed_log = sealed_recorded(&secret);
        let credential = front_sign_in(&secret, "the-token").unwrap();
        let client = ApiClient::new(base.clone()).with_token(credential.clone());
        let anon = client.anonymous();
        assert!(anon.is_anonymous() && anon.token().is_none());
        assert!(anon.post("/api/e2ee/unreachable", serde_json::json!({})).await.is_err(), "no throwaway: no deposit");
        assert!(auth_of(&log.lock().unwrap(), &secret).is_empty(), "nothing went over the session's way");
        let before = sealed_log.lock().unwrap().len();
        assert!(anon.signed(reqwest::Method::POST, "/api/x", None, "proof").await.is_err());
        assert!(anon.post_with_header("/api/x", serde_json::json!({}), "x-skwod-rotation-key", "k").await.is_err());
        assert!(anon.get_with_header("/api/x", "x-skwod-install", "s").await.is_err());
        assert!(anon.guarded(reqwest::Method::GET, "/api/blobs/x").is_err());
        assert_eq!(sealed_log.lock().unwrap().len(), before, "refused before anything was sent");
        assert!(auth_of(&log.lock().unwrap(), &secret).is_empty());
        let signed = anon.clone().with_token(credential);
        assert!(!signed.is_anonymous(), "a client with a session is an ordinary one");
        assert!(!client.unsigned().is_anonymous() && client.unsigned().token().is_none());
        unregister_front(&secret);
    }

    /// Build 53, review L1: an anonymous request's way is decided BEFORE its random pause. A
    /// front that goes away during the pause does not turn it into a plain HTTP request to the
    /// front's URL (the loopback recorder gets nothing); a base of a front's shape that is not a
    /// live front has no way at all — an error, never HTTP.
    #[tokio::test]
    async fn an_anonymous_request_keeps_its_way_through_the_pause() {
        let (port, heads) = recorder().await;
        let (secret, base) = front(port);
        let sealed_log = sealed_recorded(&secret);
        let anon = ApiClient::new(base.clone()).anonymous();
        let route = anon.sealed_route().unwrap();
        assert!(matches!(route, SealedRoute::Front(ref s, _) if *s == secret));
        unregister_front(&secret); // the front goes away during the pause
        assert!(front_secret_of(&base).is_none() && looks_like_front(&base));
        anon.sealed_send(route, reqwest::Method::POST, "/api/e2ee/sealed/send", Some(serde_json::json!({}))).await.unwrap();
        assert_eq!(sealed_log.lock().unwrap().iter().filter(|(s, _)| *s == secret).count(), 1, "it went the anonymous way it was given");
        // A front-shaped base with no live front: no route, and nothing sent anywhere.
        assert!(anon.sealed_route().is_err());
        assert!(anon.post("/api/e2ee/sealed/send", serde_json::json!({})).await.is_err());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(heads.lock().unwrap().is_empty(), "nothing went to the loopback port");
        // Elsewhere (https, a LAN host) it is a connection of its own.
        assert!(matches!(ApiClient::new("https://example.invalid").anonymous().sealed_route(), Ok(SealedRoute::Direct)));
    }

    /// Review: an empty token means no token — no Authorization, no credential.
    #[tokio::test]
    async fn an_empty_token_client_gets_no_auth() {
        let (secret, base) = front(4999);
        let log = recorded(&secret);
        let _signed_in = front_sign_in(&secret, "someone-elses-session").unwrap();
        let client = ApiClient::new(base.clone()).with_token("");
        assert_eq!(client.token(), None);
        client.request(reqwest::Method::GET, "/api/x", None).await.unwrap();
        assert_eq!(auth_of(&log.lock().unwrap(), &secret), vec![None]);
        unregister_front(&secret);
    }

    /// Review (H2): a suspect front gets nothing, pre-auth included.
    #[tokio::test]
    async fn a_suspect_front_gets_nothing() {
        let (secret, base) = front(4998);
        let log = recorded(&secret);
        let epoch = front_suspect_epoch(&secret).unwrap();
        front_suspect(&secret);
        assert!(ApiClient::new(base.clone()).post("/api/auth/login", serde_json::json!({"password": "p"})).await.is_err());
        assert!(auth_of(&log.lock().unwrap(), &secret).is_empty(), "nothing sent");
        assert!(!front_trust_if(&secret, epoch), "a suspicion newer than the challenge is not cleared");
        let epoch = front_suspect_epoch(&secret).unwrap();
        assert!(front_trust_if(&secret, epoch));
        assert!(!front_trust_if("unknown", 0) && front_suspect_epoch("unknown").is_none(), "unknown: never trusted");
        // A re-key carries the suspicion over.
        front_suspect(&secret);
        let next = hex::encode(rand::random::<[u8; 16]>());
        front_rekey(&secret, &next, 4997);
        assert!(is_front_suspect(&format!("http://127.0.0.1:4997/{next}")), "still suspect after a re-key");
        unregister_front(&next);
        register_front(&secret, 4998);
        assert!(ApiClient::new(base).post("/api/auth/login", serde_json::json!({})).await.is_ok());
        unregister_front(&secret);
    }

    /// Review: building a client changes nothing a front injects; a real token given to a front
    /// client is not kept (fail closed) — only an explicit sign-in sets the token.
    #[test]
    fn building_a_client_does_not_change_the_front_token() {
        let (secret, base) = front(4000);
        let credential = front_sign_in(&secret, "t-signed-in").unwrap();
        let other = ApiClient::new(base.clone()).with_token("t-from-a-builder");
        assert_eq!(other.token(), None, "a real token is never kept by a front client");
        assert_eq!(front_token_for(&secret, &credential).as_deref(), Some("t-signed-in"));
        let _again = ApiClient::new(base).with_token(credential.clone());
        assert_eq!(front_token_for(&secret, &credential).as_deref(), Some("t-signed-in"));
        unregister_front(&secret);
    }

    /// Review: after a sign-out, a rotate (or anything but an explicit sign-in) sets nothing.
    #[test]
    fn a_set_after_sign_out_is_rejected() {
        let (secret, _) = front(4001);
        let credential = front_sign_in(&secret, "t1").unwrap();
        assert!(front_rotate(&secret, &credential, "t2"));
        assert_eq!(front_token_for(&secret, &credential).as_deref(), Some("t2"));
        front_sign_out(&secret);
        assert!(!front_rotate(&secret, &credential, "t3"), "signed out: refused");
        assert_eq!(front_token_for(&secret, &credential), None);
        assert_eq!(front_current_token(&secret), None);
        let fresh = front_sign_in(&secret, "t4").unwrap();
        assert_ne!(fresh, credential);
        assert_eq!(front_token_for(&secret, &credential), None, "the old credential stays dead");
        unregister_front(&secret);
    }

    /// Review: one credential never unlocks another session's token (nor another front's).
    #[test]
    fn one_credential_cannot_use_another_sessions_token() {
        let (a, _) = front(4002);
        let (b, _) = front(4003);
        let ca = front_sign_in(&a, "token-a").unwrap();
        let cb = front_sign_in(&b, "token-b").unwrap();
        assert_eq!(front_token_for(&a, &cb), None);
        assert_eq!(front_token_for(&b, &ca), None);
        assert_eq!(front_token_for(&a, &format!("{FRONT_CREDENTIAL_PREFIX}{}", "0".repeat(32))), None, "a guessed credential");
        assert_eq!(front_token_for(&a, &ca).as_deref(), Some("token-a"));
        unregister_front(&a);
        unregister_front(&b);
    }

    /// Review: a re-key carries a signed-in session over under a NEW credential (the old one maps
    /// to nothing); a signed-out session stays signed out — a re-key never re-arms it.
    #[test]
    fn a_rekey_moves_the_session_and_never_re_arms_a_signed_out_one() {
        let (a, _) = front(4100);
        let c1 = front_sign_in(&a, "tok").unwrap();
        let b = hex::encode(rand::random::<[u8; 16]>());
        let c2 = front_rekey(&a, &b, 4101).expect("signed in: a new credential");
        assert_ne!(c1, c2);
        assert_eq!(front_token_for(&b, &c1), None);
        assert_eq!(front_token_for(&b, &c2).as_deref(), Some("tok"));
        assert!(is_front_base(&format!("http://127.0.0.1:4101/{b}")) && !is_front_base(&format!("http://127.0.0.1:4100/{a}")));
        front_sign_out(&b);
        let c = hex::encode(rand::random::<[u8; 16]>());
        assert_eq!(front_rekey(&b, &c, 4102), None, "signed out stays signed out");
        assert_eq!(front_current_token(&c), None);
        unregister_front(&c);
    }

    /// Review: a front-shaped loopback URL that is not a live front gets nothing at all.
    #[tokio::test]
    async fn a_dead_front_url_gets_nothing() {
        let (port, heads) = recorder().await;
        let dead = format!("http://127.0.0.1:{port}/{}", "c".repeat(32));
        assert!(looks_like_front(&dead) && !is_front_base(&dead));
        let client = ApiClient::new(dead).with_token(format!("front-{}", "d".repeat(32)));
        assert_eq!(client.token(), None);
        assert!(client.request(reqwest::Method::GET, "/api/x", None).await.is_err());
        assert!(client.anonymous().request(reqwest::Method::POST, "/api/sealed/deposit", None).await.is_err());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(heads.lock().unwrap().is_empty());
    }

    /// Review: compare-and-clear is atomic — a raise after the captured epoch always survives.
    #[test]
    fn a_raise_after_the_capture_survives_any_clear() {
        let s = Suspicion::default();
        assert!(!s.is_suspect());
        let e1 = s.raise();
        let captured = s.epoch();
        let _e2 = s.raise();
        assert!(!s.clear_if(captured), "raised after the capture: still suspect");
        assert!(s.is_suspect());
        assert!(s.clear_if(s.epoch()));
        assert!(!s.is_suspect());
        assert!(!s.clear_if(e1) || !s.is_suspect(), "an older clear changes nothing");
    }

    #[test]
    fn only_a_live_front_url_counts() {
        let secret = "e".repeat(32);
        assert!(!is_front_base(&format!("http://127.0.0.1:4000/{secret}")));
        register_front(&secret, 4000);
        assert!(!is_front_base(&format!("http://127.0.0.1:4001/{secret}")), "the exact port, not just the secret");
        assert!(is_front_base(&format!("http://127.0.0.1:4000/{secret}")));
        assert!(is_front_base(&format!("http://127.0.0.1:4000/{secret}/api/x")));
        assert!(!is_front_base(&format!("https://example.org/{secret}")), "never a remote URL");
        assert!(!is_front_base("http://127.0.0.1:4000/other"));
        unregister_front(&secret);
    }

    /// Review: a front client whose front is gone sends nothing (not even its credential).
    #[tokio::test]
    async fn a_front_client_fails_closed_when_the_front_is_gone() {
        let (port, heads) = recorder().await;
        let (secret, base) = front(port);
        let credential = front_sign_in(&secret, "t").unwrap();
        let client = ApiClient::new(base).with_token(credential);
        unregister_front(&secret);
        assert!(client.request(reqwest::Method::GET, "/api/x", None).await.is_err());
        assert!(client.guarded(reqwest::Method::GET, "/api/x").is_err(), "nor a blob request");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(heads.lock().unwrap().is_empty(), "nothing reached the port");
    }
}

#[cfg(test)]
mod ct_tests {
    #[test]
    fn credentials_compare_exactly() {
        assert!(super::ct_eq(b"front-abc", b"front-abc"));
        assert!(!super::ct_eq(b"front-abc", b"front-abd"));
        assert!(!super::ct_eq(b"front-abc", b"front-ab"));
        assert!(!super::ct_eq(b"", b"x"));
    }
}

#[cfg(test)]
mod sealed_https_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A keep-alive HTTP/1.1 server: every connection it accepts gets an index; it records the
    /// head of each request under the index of the connection it came on, answers 200 `{}` with a
    /// cookie, and keeps the connection open for the next request.
    async fn keep_alive_server() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<Vec<String>>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let conns: std::sync::Arc<std::sync::Mutex<Vec<Vec<String>>>> = Default::default();
        let all = conns.clone();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let index = { let mut c = all.lock().unwrap(); c.push(Vec::new()); c.len() - 1 };
                let all = all.clone();
                tokio::spawn(async move {
                    let mut buf: Vec<u8> = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        // One request: the head, then a body of content-length bytes.
                        let head_end = loop {
                            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break i + 4 }
                            match tcp.read(&mut chunk).await { Ok(0) | Err(_) => return, Ok(n) => buf.extend_from_slice(&chunk[..n]) }
                        };
                        let head = String::from_utf8_lossy(&buf[..head_end]).to_lowercase();
                        let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
                        while buf.len() < head_end + len {
                            match tcp.read(&mut chunk).await { Ok(0) | Err(_) => return, Ok(n) => buf.extend_from_slice(&chunk[..n]) }
                        }
                        buf.drain(..head_end + len);
                        all.lock().unwrap()[index].push(head);
                        if tcp.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nset-cookie: tracker=1\r\n\r\n{}").await.is_err() { return }
                    }
                });
            }
        });
        (port, conns)
    }

    /// Build 53 (e) + (c): over https (here: plain http to loopback, the same client code), every
    /// sealed request opens a connection of its own — never one of the signed-in client's pool,
    /// never one an earlier sealed request used — and carries nothing of the session: no
    /// Authorization, no build, no device proof, no rotation key, no cookie, no user agent.
    /// The control: the signed-in client keeps ONE connection for all its requests.
    #[tokio::test(flavor = "multi_thread")]
    async fn every_sealed_request_opens_its_own_connection_and_says_nothing_of_the_session() {
        let (port, conns) = keep_alive_server().await;
        let signed_in = ApiClient::new(format!("http://127.0.0.1:{port}")).with_token("the-session-token");
        let sealed = signed_in.anonymous();
        signed_in.get("/api/auth/me").await.unwrap();
        sealed.post("/api/e2ee/sealed/send", json!({ "messages": [] })).await.unwrap();
        signed_in.get("/api/auth/me").await.unwrap();
        sealed.post("/api/e2ee/sealed/send", json!({ "messages": [] })).await.unwrap();
        sealed.get("/api/e2ee/trust-root").await.unwrap();
        signed_in.get("/api/auth/me").await.unwrap();
        // (Each answer is read before the next request goes out; a connection is counted when
        // accepted.)
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let conns = conns.lock().unwrap().clone();
        let authed: Vec<&Vec<String>> = conns.iter().filter(|c| c.iter().any(|h| h.contains("authorization"))).collect();
        assert_eq!(authed.len(), 1, "the control: the signed-in client reuses its connection: {conns:?}");
        assert_eq!(authed[0].len(), 3);
        assert!(authed[0].iter().all(|h| h.contains("authorization: bearer the-session-token")), "no sealed request on the signed-in connection: {conns:?}");
        let sealed_conns: Vec<&Vec<String>> = conns.iter().filter(|c| !c.iter().any(|h| h.contains("authorization"))).collect();
        assert_eq!(sealed_conns.len(), 3, "one connection per sealed request: {conns:?}");
        for c in sealed_conns {
            assert_eq!(c.len(), 1, "a sealed connection carries one request: {c:?}");
            for bad in ["authorization", "x-skwod-build", "x-skwod-device-proof", "x-skwod-rotation-key", "cookie", "user-agent", "the-session-token", "front-"] {
                assert!(!c[0].contains(bad), "{bad} on a sealed request: {}", c[0]);
            }
        }
    }
}

/// Header carrying a device proof's ML-DSA co-signature (base64). A host that predates it
/// ignores it.
pub const DEVICE_PQ_PROOF_HEADER: &str = "x-skwod-device-pq-proof";

/// The headers of a device proof (`Engine::device_proof`): `<ts>.<EC signature>` and, after a
/// `|`, the ML-DSA co-signature of the same operation in a header of its own.
fn proof_headers(proof: &str) -> Vec<(&'static str, &str)> {
    match proof.split_once('|') {
        Some((ec, pq)) => vec![("x-skwod-device-proof", ec), (DEVICE_PQ_PROOF_HEADER, pq)],
        None => vec![("x-skwod-device-proof", proof)],
    }
}
