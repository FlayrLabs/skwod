//! The host admin page: one screen with a big **Start server** button, then the invite (copy +
//! QR), status, how many people are on it, and Stop / Restart. The Docker image, the NAS
//! templates and the desktop host app (`host/`) all show this same page.
//!
//! It is a separate HTTP listener with its own router. It is NOT part of the API router, so it
//! is never served over p2p or through a reverse proxy that fronts the API — reaching it takes
//! a TCP connection to its own port:
//!
//! - default `127.0.0.1:3477` — this machine only;
//! - in a container, the LAN (`SKWOD_ADMIN_LISTEN=0.0.0.0:3477`), where a **one-time token**
//!   printed to the log (Unraid/Synology show container logs in their UI) is the way in.
//!
//! On a loopback bind the desktop host app (`host/`) is the other client. `<data>/admin.url`
//! (0600) holds the page URL with the launch key and, on a second line, this process's pid.
//! Before the app sends that key anywhere it makes the listener prove it holds it
//! (`POST /admin/api/challenge`: an HMAC over the app's nonce) — so a local process that grabbed
//! the port of a dead server gets no credential. To open the page in a browser the app asks for
//! a single-use ticket (`POST /admin/api/ticket`), good for ten seconds and only for a login
//! that carries the page's own `Origin`; the app passes it to the browser inside a private file,
//! never on a command line.
//!
//! What a signed-in admin can do: start/stop/restart hosting, see and mint invites (friend
//! invites need the owner's approval in the app), see counts. What it cannot do: read anything
//! — the server holds only ciphertext — or see who the members are.
//!
//! Browser-facing hardening: `HttpOnly; SameSite=Strict` session cookie; every state change
//! needs a custom header (so a cross-site form can't send it) and a same-origin `Origin`; on a
//! loopback bind the `Host` header must be a loopback name, elsewhere an address or a local name
//! (DNS rebinding); a strict CSP with no inline script; no CORS; login attempts are rate limited.
//!
//! **Who may reach it** (`SKWOD_ADMIN_ACCESS`):
//! - `local` (the default): only this machine. On a non-loopback bind (a container's
//!   `0.0.0.0:3477`) every request whose peer is not [`local_peer`] is refused, so host
//!   networking or a port published to the LAN does not put the page on the network.
//! - `lan`: anyone who can reach the port, and then only with the admin password
//!   (`SKWOD_ADMIN_PASSWORD`, 12+ characters; refused without one). The one-time token is off
//!   there, and the owner setup link is shown to a signed-in admin: the operator chose a page on
//!   their network.
//!
//! The admin password, when set, also works in `local` mode, next to the one-time token. Only an
//! Argon2id hash of it is kept (`<data>/admin-password`, 0600); the variable is taken out of the
//! process environment before anything is started, so no child process inherits it, and it is
//! never logged. Changing the variable and restarting replaces it; clearing it removes it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::control::{HostControl, Phase};
use crate::state::now_ms;

pub const DEFAULT_LISTEN: &str = "127.0.0.1:3477";
const COOKIE: &str = "skwod_admin";
const SESSION_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
const MAX_SESSIONS: usize = 8;
/// File (0600, in the data dir) holding the admin URL with the launch key, for the desktop host
/// app. Written only when the page is bound to loopback.
pub const LAUNCH_FILE: &str = "admin.url";
/// File (0600, in the data dir) holding the Argon2id hash of the admin password.
pub const PASSWORD_FILE: &str = "admin-password";
/// Shortest admin password accepted.
pub const MIN_PASSWORD_CHARS: usize = 12;
/// Admin-password sign-in budgets. FAILURES are what is counted, and nothing here ever refuses
/// a correct password because of other peers: limits DELAY, they don't refuse. The cheap
/// credentials (one-time token, launch key, ticket) are checked before any of this and never
/// wait on it.
/// - each peer bucket (IPv4 address, IPv6 /64): after [`PEER_FAILURES`] failures in
///   [`FAIL_WINDOW`] its next attempt first waits 1, 2, 4 … s (at most [`BACKOFF_CAP`]); one
///   attempt of a bucket in flight at a time (a second one is answered 429 at once);
/// - a SHARED bucket (with `lan` access, the container's gateway, which docker-proxy can make
///   every LAN client look like) has no per-peer backoff and no in-flight limit, so one noisy
///   device cannot slow the owner behind the same address; the network budget covers it;
/// - every non-local peer together: [`GLOBAL_FAILURES`] failures in [`FAIL_WINDOW`]; past that,
///   non-local verifications run one at a time, each starting [`TARPIT_BASE`] (growing, at most
///   [`TARPIT_CAP`]) after the previous one COMPLETED. A request that is dropped while it waits
///   reserves nothing; the right password still gets in, slowly;
/// - this machine (each local address its own bucket, [`LOCAL_FAILURES`]) never touches the
///   network's budget or tarpit and has its own Argon2 slots.
///
/// Argon2 slots, the tarpit turn and the bucket's in-flight place are moved into the blocking
/// hash itself, so a client that disconnects mid-hash frees nothing until the hash is done; an
/// attempt dropped before its hash completed counts as a failure.
const FAIL_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);
const PEER_FAILURES: usize = 5;
const LOCAL_FAILURES: usize = 20;
const GLOBAL_FAILURES: usize = 30;
const BACKOFF_CAP: std::time::Duration = std::time::Duration::from_secs(300);
const TARPIT_BASE: std::time::Duration = std::time::Duration::from_secs(5);
const TARPIT_CAP: std::time::Duration = std::time::Duration::from_secs(60);
/// Argon2 verifications at once: for the network, and reserved for this machine.
const REMOTE_VERIFY_SLOTS: usize = 4;
const LOCAL_VERIFY_SLOTS: usize = 2;
/// Shared-bucket attempts at once (waiting or hashing); more are answered 429.
const MAX_SHARED_WAITERS: usize = 16;
/// Attempts queued for a tarpit turn; more are answered 429 ("busy"), so a crowd cannot push
/// the owner's turn minutes away. One place per bucket (and per IPv6 /64), and the last place is
/// kept for a peer with no failures in the window (a fresh device: the owner).
const TARPIT_QUEUE: usize = 8;
/// Failures from one link-local / unique-local IPv6 /64 together (its addresses each have their
/// own bucket too), so rotating addresses inside one /64 does not dodge the backoff.
const NET_FAILURES: usize = 3 * PEER_FAILURES;
/// Buckets remembered. Past this, an idle or expired bucket is forgotten (oldest failure first);
/// one still backing off or in use never is, and if none can go the new peer is told "busy".
const MAX_BUCKETS: usize = 4096;
/// The last table entries, kept for peers with no bucket yet and no failing /64: a fresh device
/// (the owner's) can still get an entry when everything else is held by peers backing off.
const FRESH_BUCKETS: usize = 64;
/// Failures remembered beyond a limit: past this the outcome (tarpit interval, backoff) no longer
/// changes, so older entries are dropped instead of growing the queue.
const FAILURE_SLACK: usize = 9;

/// Poison-tolerant lock: the gate's state stays usable (and a guard can still be dropped while
/// unwinding) if a holder panicked.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What kind of peer a sign-in comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKind {
    /// This machine: own buckets (per address), own slots, no tarpit.
    Local,
    /// A peer with an address of its own (IPv4 /32, IPv6 /64).
    Remote,
    /// An address many clients may share (the gateway with `lan` access): no per-peer limits.
    Shared,
}

#[derive(Default)]
struct BucketState {
    failures: std::collections::VecDeque<tokio::time::Instant>,
    blocked_until: Option<tokio::time::Instant>,
    /// Attempts using this bucket right now (at most one for a peer's own bucket).
    active: usize,
    /// Holds one of the tarpit queue's places.
    tarpit_queued: bool,
}

impl BucketState {
    fn blocked(&self, now: tokio::time::Instant) -> bool {
        self.blocked_until.is_some_and(|t| t > now)
    }
}

#[derive(Default)]
struct GateState {
    buckets: HashMap<String, BucketState>,
    /// Non-local failures, newest last.
    global_failures: std::collections::VecDeque<tokio::time::Instant>,
    /// When the last non-local verification completed.
    last_completed: Option<tokio::time::Instant>,
    /// Shared-bucket attempts in progress.
    shared_waiting: usize,
    /// Attempts waiting for a tarpit turn.
    tarpit_waiting: usize,
}

impl GateState {
    /// Makes room for one more bucket, or says there is none: only buckets that are idle or whose
    /// backoff has expired may be forgotten, never one still backing off or in use (else
    /// creating 4096 addresses would reset an attacker's own backoff).
    fn make_room(&mut self, now: tokio::time::Instant, needed: usize, limit: usize, keep: &[&String]) -> bool {
        if self.buckets.len() + needed <= limit {
            return true;
        }
        let evictable = |k: &String, b: &BucketState| !keep.contains(&k) && b.active == 0 && !b.tarpit_queued && !b.blocked(now);
        self.buckets.retain(|k, b| {
            prune(&mut b.failures, now);
            !(evictable(k, b) && b.failures.is_empty())
        });
        while self.buckets.len() + needed > limit {
            let oldest = self.buckets.iter().filter(|(k, b)| evictable(k, b)).min_by_key(|(_, b)| b.failures.back().copied()).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => self.buckets.remove(&k),
                None => return false,
            };
        }
        true
    }
}

type Verifier = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

struct GateInner {
    state: Mutex<GateState>,
    remote: Arc<tokio::sync::Semaphore>,
    local: Arc<tokio::sync::Semaphore>,
    /// One tarpitted verification at a time (held until its hash is done).
    tarpit: Arc<tokio::sync::Semaphore>,
    verify: Verifier,
}

/// See the budgets above.
#[derive(Clone)]
pub struct LoginGate(Arc<GateInner>);

/// A place in the tarpit queue (and its buckets' one place each), given back on drop.
struct TarpitPlace {
    gate: Arc<GateInner>,
    keys: Vec<String>,
}

impl TarpitPlace {
    fn take(guard: &AttemptGuard) -> Option<Self> {
        let mut st = lock(&guard.gate.state);
        let keys: Vec<String> = guard.bucket.iter().chain(guard.net.iter()).cloned().collect();
        if keys.iter().any(|k| st.buckets.get(k).is_some_and(|b| b.tarpit_queued)) {
            return None;
        }
        let places = if guard.fresh { TARPIT_QUEUE } else { TARPIT_QUEUE - 1 };
        if st.tarpit_waiting >= places {
            return None;
        }
        st.tarpit_waiting += 1;
        for k in &keys {
            if let Some(b) = st.buckets.get_mut(k) {
                b.tarpit_queued = true;
            }
        }
        Some(Self { gate: guard.gate.clone(), keys })
    }
}

impl Drop for TarpitPlace {
    fn drop(&mut self) {
        let mut st = lock(&self.gate.state);
        st.tarpit_waiting -= 1;
        for k in &self.keys {
            if let Some(b) = st.buckets.get_mut(k) {
                b.tarpit_queued = false;
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum GateRefusal {
    /// This bucket already has an attempt running.
    InFlight,
    /// Too many attempts already waiting (shared bucket, tarpit queue, bucket table): try again
    /// shortly.
    Busy,
}

fn prune(q: &mut std::collections::VecDeque<tokio::time::Instant>, now: tokio::time::Instant) {
    while q.front().is_some_and(|t| now.duration_since(*t) >= FAIL_WINDOW) {
        q.pop_front();
    }
}

/// The /64 bucket over a per-address (link-local / unique-local IPv6) bucket key, if it is one.
fn net_bucket(key: &str) -> Option<String> {
    let v6: std::net::Ipv6Addr = key.parse().ok()?;
    let s = v6.segments();
    Some(format!("net:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3]))
}

impl Default for LoginGate {
    fn default() -> Self {
        Self::with_verifier(Arc::new(|presented: &str, phc: &str| crate::auth::verify_secret(presented, phc)))
    }
}

impl LoginGate {
    fn with_verifier(verify: Verifier) -> Self {
        Self(Arc::new(GateInner {
            state: Mutex::default(),
            remote: Arc::new(tokio::sync::Semaphore::new(REMOTE_VERIFY_SLOTS)),
            local: Arc::new(tokio::sync::Semaphore::new(LOCAL_VERIFY_SLOTS)),
            tarpit: Arc::new(tokio::sync::Semaphore::new(1)),
            verify,
        }))
    }

    /// Takes the bucket's in-flight place (not for shared buckets) and says until when it must
    /// back off first: the later of its own and (link-local / unique-local IPv6) its /64's. The
    /// guard records a failure if it is dropped unfinished.
    fn begin(&self, bucket: String, kind: PeerKind) -> Result<AttemptGuard, GateRefusal> {
        let now = tokio::time::Instant::now();
        let mut st = lock(&self.0.state);
        // (No guard exists before the checks: dropping one takes this lock.)
        if kind == PeerKind::Shared {
            if st.shared_waiting >= MAX_SHARED_WAITERS {
                return Err(GateRefusal::Busy);
            }
            st.shared_waiting += 1;
            return Ok(AttemptGuard { gate: self.0.clone(), bucket: None, net: None, kind, done: false, backoff: None, fresh: false });
        }
        let net = if kind == PeerKind::Remote { net_bucket(&bucket) } else { None };
        if st.buckets.get(&bucket).is_some_and(|b| b.active > 0) {
            return Err(GateRefusal::InFlight);
        }
        // Room for every missing key first, then insert: making room for one must not evict the
        // other (or anything this attempt uses).
        let keys: Vec<&String> = std::iter::once(&bucket).chain(net.iter()).collect();
        let missing = keys.iter().filter(|k| !st.buckets.contains_key(**k)).count();
        if missing > 0 {
            let net_failing = net.as_ref().and_then(|k| st.buckets.get(k)).is_some_and(|b| b.failures.iter().any(|t| now.duration_since(*t) < FAIL_WINDOW));
            let fresh_peer = !st.buckets.contains_key(&bucket) && !net_failing;
            let limit = if fresh_peer { MAX_BUCKETS } else { MAX_BUCKETS - FRESH_BUCKETS };
            if !st.make_room(now, missing, limit, &keys) {
                return Err(GateRefusal::Busy);
            }
            for k in &keys {
                st.buckets.entry((*k).clone()).or_default();
            }
        }
        let mut backoff = None;
        let mut fresh = false;
        for (i, key) in keys.iter().enumerate() {
            let Some(b) = st.buckets.get_mut(*key) else { return Err(GateRefusal::Busy) };
            prune(&mut b.failures, now);
            if i == 0 {
                fresh = b.failures.is_empty();
            }
            b.active += 1;
            backoff = backoff.max(b.blocked_until.filter(|t| *t > now));
        }
        Ok(AttemptGuard { gate: self.0.clone(), bucket: Some(bucket), net, kind, done: false, backoff, fresh })
    }

    /// The tarpit interval while the network's failure budget is spent, else `None`.
    fn tarpit_interval(&self) -> Option<std::time::Duration> {
        let now = tokio::time::Instant::now();
        let mut st = lock(&self.0.state);
        prune(&mut st.global_failures, now);
        let over = st.global_failures.len().checked_sub(GLOBAL_FAILURES)?;
        Some(TARPIT_BASE.saturating_mul(1 << (over / GLOBAL_FAILURES).min(8) as u32).min(TARPIT_CAP))
    }

    /// One admin-password check. `Ok(true)` = the password is right.
    pub async fn attempt(&self, bucket: String, kind: PeerKind, phc: String, presented: String) -> Result<bool, GateRefusal> {
        let mut guard = self.begin(bucket, kind)?;
        if let Some(until) = guard.backoff {
            tokio::time::sleep_until(until).await;
        }
        let slots = if kind == PeerKind::Local { &self.0.local } else { &self.0.remote };
        let mut tarpit = None;
        let slot = loop {
            if kind != PeerKind::Local && tarpit.is_none() && self.tarpit_interval().is_some() {
                let Some(queued) = TarpitPlace::take(&guard) else {
                    guard.done = true; // refused before any guess was made: not a failure
                    return Err(GateRefusal::Busy);
                };
                let turn = self.0.tarpit.clone().acquire_owned().await.expect("never closed");
                // Measured from the last COMPLETED verification, so waiting requests that were
                // dropped push nothing ahead; never more than the cap from now.
                if let Some(interval) = self.tarpit_interval() {
                    let now = tokio::time::Instant::now();
                    let last = lock(&self.0.state).last_completed.unwrap_or(now);
                    tokio::time::sleep_until((last + interval).min(now + TARPIT_CAP)).await;
                }
                drop(queued);
                tarpit = Some(turn);
            }
            let slot = slots.clone().acquire_owned().await.expect("never closed");
            // Decide again: the budget may have run out while this attempt queued for a slot.
            if kind != PeerKind::Local && tarpit.is_none() && self.tarpit_interval().is_some() {
                drop(slot);
                continue;
            }
            break slot;
        };
        let verify = self.0.verify.clone();
        // From here on everything lives in the blocking task: the slot, the tarpit turn and the
        // bucket's place are released only when the hash is done, whatever the client does.
        let ok = tokio::task::spawn_blocking(move || {
            let ok = verify(&presented, &phc);
            guard.finish(ok);
            drop((slot, tarpit));
            ok
        });
        Ok(ok.await.unwrap_or(false))
    }
}

struct AttemptGuard {
    gate: Arc<GateInner>,
    bucket: Option<String>,
    /// The /64 over a link-local / unique-local IPv6 address.
    net: Option<String>,
    kind: PeerKind,
    done: bool,
    backoff: Option<tokio::time::Instant>,
    /// The peer's own bucket had no failures in the window when this attempt began.
    fresh: bool,
}

impl AttemptGuard {
    fn finish(mut self, ok: bool) {
        self.record(ok, true);
        self.done = true;
    }

    fn record(&self, ok: bool, completed: bool) {
        let now = tokio::time::Instant::now();
        let mut st = lock(&self.gate.state);
        if self.kind != PeerKind::Local {
            if completed {
                st.last_completed = Some(now);
            }
            if !ok {
                prune(&mut st.global_failures, now);
                st.global_failures.push_back(now);
                while st.global_failures.len() > GLOBAL_FAILURES * FAILURE_SLACK {
                    st.global_failures.pop_front();
                }
            }
        }
        let own_limit = if self.kind == PeerKind::Local { LOCAL_FAILURES } else { PEER_FAILURES };
        let keys = self.bucket.iter().map(|k| (k, own_limit, false)).chain(self.net.iter().map(|k| (k, NET_FAILURES, true)));
        for (key, limit, is_net) in keys {
            let Some(b) = st.buckets.get_mut(key) else { continue };
            if ok {
                // The right password clears the peer's own bucket; the /64's failures may be
                // someone else's, and age out by themselves.
                if !is_net {
                    b.failures.clear();
                    b.blocked_until = None;
                }
                continue;
            }
            prune(&mut b.failures, now);
            b.failures.push_back(now);
            while b.failures.len() > limit + FAILURE_SLACK {
                b.failures.pop_front();
            }
            if let Some(k) = b.failures.len().checked_sub(limit) {
                b.blocked_until = Some(now + std::time::Duration::from_secs(1 << k.min(16)).min(BACKOFF_CAP));
            }
        }
    }
}

impl Drop for AttemptGuard {
    fn drop(&mut self) {
        if !self.done {
            self.record(false, false);
        }
        let mut st = lock(&self.gate.state);
        for k in self.bucket.iter().chain(self.net.iter()) {
            if let Some(b) = st.buckets.get_mut(k) {
                b.active = b.active.saturating_sub(1);
            }
        }
        if self.kind == PeerKind::Shared {
            st.shared_waiting -= 1;
        }
    }
}

/// The sign-in bucket and kind of a peer. `gateway`: the container's default gateway, if any.
fn classify(access: Access, ip: std::net::IpAddr, extra: &[crate::client_key::IpNet], gateway: Option<std::net::Ipv4Addr>) -> (String, PeerKind) {
    let ip = crate::client_key::canonical(ip);
    if local_peer(access, ip, extra, gateway) {
        (ip.to_string(), PeerKind::Local)
    } else if gateway.is_some_and(|gw| std::net::IpAddr::V4(gw) == ip) {
        (ip.to_string(), PeerKind::Shared)
    } else {
        (peer_bucket(ip), PeerKind::Remote)
    }
}

/// The rate-limit bucket of a peer: its IPv4 address, or its IPv6 /64 for global addresses
/// (one host can hold a whole /64, so per-address buckets would be free to it). Link-local
/// (fe80::/10) and unique-local (fc00::/7) addresses are bucketed one by one: there one /64 is
/// the whole home network, owner included.
fn peer_bucket(ip: std::net::IpAddr) -> String {
    match crate::client_key::canonical(ip) {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80 => v6.to_string(),
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// Who may reach the admin page (`SKWOD_ADMIN_ACCESS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// This machine only (the default).
    Local,
    /// The LAN, with the admin password.
    Lan,
}

impl Access {
    fn parse(v: Option<&str>) -> Result<Self, String> {
        match v.map(str::trim).unwrap_or("").to_ascii_lowercase().as_str() {
            "" | "local" => Ok(Self::Local),
            "lan" => Ok(Self::Lan),
            other => Err(format!("SKWOD_ADMIN_ACCESS={other:?} is not local or lan")),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Lan => "lan",
        }
    }
}

/// The admin settings read from the environment by [`capture_env`].
#[derive(Default)]
struct AdminEnv {
    access: Option<String>,
    password: Option<String>,
}

static ADMIN_ENV: Mutex<Option<AdminEnv>> = Mutex::new(None);

/// Read `SKWOD_ADMIN_ACCESS` / `SKWOD_ADMIN_PASSWORD` and take the password OUT of the process
/// environment, so LiveKit and anything else this process starts never inherits it. Call it
/// while the process is still single-threaded (before the runtime starts).
pub fn capture_env() {
    let env = AdminEnv { access: std::env::var("SKWOD_ADMIN_ACCESS").ok(), password: std::env::var("SKWOD_ADMIN_PASSWORD").ok() };
    std::env::remove_var("SKWOD_ADMIN_PASSWORD");
    *ADMIN_ENV.lock().unwrap_or_else(|e| e.into_inner()) = Some(env);
}

fn take_env() -> AdminEnv {
    ADMIN_ENV.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_else(|| AdminEnv {
        // Not captured (tests, or a caller that skipped it): read, but leave the environment be.
        access: std::env::var("SKWOD_ADMIN_ACCESS").ok(),
        password: std::env::var("SKWOD_ADMIN_PASSWORD").ok(),
    })
}

/// Why `password` is not acceptable as the admin password, if it is not. Never echoes it.
pub fn password_problem(password: &str) -> Option<&'static str> {
    const COMMON: &[&str] = &[
        "password", "passwort", "passwordpassword", "admin", "adminadmin", "administrator", "skwod", "skwodadmin", "unraid", "unraidadmin",
        "qwerty", "qwertyuiop", "qwertyuiopas", "asdfghjkl", "letmein", "changeme", "welcome", "iloveyou", "abcdefghijkl", "abc", "abcabcabcabc",
    ];
    let chars = password.chars().count();
    if chars < MIN_PASSWORD_CHARS {
        return Some("it is shorter than 12 characters");
    }
    if password.len() > 1024 {
        return Some("it is longer than 1024 bytes");
    }
    if password.chars().collect::<std::collections::HashSet<_>>().len() < 5 {
        return Some("it repeats too few different characters");
    }
    if password.chars().all(|c| c.is_ascii_digit()) {
        return Some("it is only digits");
    }
    let letters: String = password.chars().filter(|c| c.is_alphabetic()).flat_map(char::to_lowercase).collect();
    if COMMON.contains(&letters.as_str()) {
        return Some("it is a well-known password with a few digits or symbols added");
    }
    None
}

/// The access mode for this run: `lan` only with a password; anything unknown is `local`.
fn resolve_access(raw: Option<&str>, has_password: bool) -> Access {
    match Access::parse(raw) {
        Err(e) => {
            eprintln!("[skwod] {e}: the admin page stays on this machine only (local).");
            Access::Local
        }
        Ok(Access::Lan) if !has_password => {
            eprintln!("[skwod] SKWOD_ADMIN_ACCESS=lan needs an admin password (SKWOD_ADMIN_PASSWORD, at least {MIN_PASSWORD_CHARS} characters). Without one the admin page stays on this machine only (local).");
            Access::Local
        }
        Ok(a) => a,
    }
}

/// Decide the admin password for this run and keep its hash in `<data>/admin-password`:
/// unchanged → the stored hash; new or changed → a new hash; empty or refused → none (and the
/// old hash is removed, so an old password never keeps working). Logs what happened, never the
/// password.
fn settle_password(data: &Path, password: Option<String>) -> Option<String> {
    let file = data.join(PASSWORD_FILE);
    let stored = std::fs::read_to_string(&file).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let Some(password) = password.filter(|p| !p.is_empty()) else {
        if stored.is_some() && std::fs::remove_file(&file).is_ok() {
            println!("[skwod] Admin password removed (SKWOD_ADMIN_PASSWORD is empty).");
        }
        return None;
    };
    if let Some(problem) = password_problem(&password) {
        eprintln!("[skwod] SKWOD_ADMIN_PASSWORD refused: {problem}. Password sign-in is OFF until you set a stronger one (at least {MIN_PASSWORD_CHARS} characters) and restart.");
        let _ = std::fs::remove_file(&file);
        return None;
    }
    if let Some(phc) = stored.filter(|phc| crate::auth::verify_secret(&password, phc)) {
        return Some(phc);
    }
    let phc = crate::auth::hash_secret(&password).ok()?;
    if let Err(e) = write_private(&file, &format!("{phc}\n")) {
        tracing::warn!(error = %e, "could not store the admin password hash; it works until the next restart");
    }
    println!("[skwod] Admin password set.");
    Some(phc)
}

const INDEX_HTML: &str = include_str!("admin_ui/index.html");
const APP_JS: &str = include_str!("admin_ui/admin.js");
const APP_CSS: &str = include_str!("admin_ui/admin.css");

fn digest(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill(buf.as_mut_slice());
    hex::encode(buf)
}

/// `XXXXX-XXXXX-XXXXX-XXXXX` (100 bits) from an alphabet without 0/O/1/I: typed from a log.
fn generate_token() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::rngs::OsRng;
    let group = |rng: &mut rand::rngs::OsRng| (0..5).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char).collect::<String>();
    (0..4).map(|_| group(&mut rng)).collect::<Vec<_>>().join("-")
}

fn normalize_token(t: &str) -> String {
    t.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

pub struct AdminAuth {
    /// Hash of the printed token; `None` once it has been used.
    one_time: Mutex<Option<[u8; 32]>>,
    /// Hash of the desktop app's launch key (loopback binds only). Reusable, loopback peers only.
    launch_key: Option<[u8; 32]>,
    /// Single-use, short-lived keys for handing a signed-in session to a browser (hash → expiry).
    /// The desktop app opens the page with one of these in the URL fragment instead of the
    /// launch key, because the URL is visible to other local users in the browser's command
    /// line; a ticket is worthless once the page has used it (or a minute later).
    tickets: Mutex<HashMap<[u8; 32], i64>>,
    sessions: Mutex<HashMap<[u8; 32], i64>>,
    loopback_only: bool,
    access: Access,
    /// Argon2id PHC string of the admin password, when one is set.
    password: Option<String>,
    gate: LoginGate,
}

/// Long enough for a browser to open the hand-off file and load the page; short enough that a
/// ticket seen anywhere is almost certainly dead.
const TICKET_TTL_MS: i64 = 10 * 1000;
/// Domain separation for [`AdminAuth::challenge`]: the proof is useless as anything else.
const CHALLENGE_CONTEXT: &[u8] = b"skwod-admin-challenge-v1:";
const MAX_TICKETS: usize = 8;

impl AdminAuth {
    /// Returns the auth state, the one-time token to print, and the launch key (loopback only).
    #[cfg(test)]
    pub fn new(loopback_only: bool) -> (Self, String, Option<String>) {
        let (auth, token, launch) = Self::with(loopback_only, Access::Local, None);
        (auth, token.expect("local access always has a token"), launch)
    }

    /// As [`Self::new`], for an access mode and an admin password hash. `lan` access has no
    /// one-time token (the password is the only way in), so the token is `None` there.
    pub fn with(loopback_only: bool, access: Access, password: Option<String>) -> (Self, Option<String>, Option<String>) {
        let token = (access == Access::Local).then(generate_token);
        let launch = loopback_only.then(|| random_hex(32));
        let auth = Self {
            one_time: Mutex::new(token.as_deref().map(|t| digest(&normalize_token(t)))),
            launch_key: launch.as_deref().map(digest),
            tickets: Mutex::default(),
            sessions: Mutex::default(),
            loopback_only,
            access,
            password,
            gate: LoginGate::default(),
        };
        (auth, token, launch)
    }

    /// Is this peer "this machine" for the admin page? See [`local_peer`].
    fn is_local(&self, peer: std::net::IpAddr) -> bool {
        local_peer(self.access, peer, &local_peers_from_env(), default_gateway())
    }

    /// The cheap credentials: the one-time token, the launch key, a ticket.
    /// `from_page`: the request carried an `Origin` header naming this very page — what a
    /// browser running our page sends, and what a bare local HTTP client does not. A ticket is
    /// only redeemable that way (and is not consumed by an attempt that lacks it).
    fn login(&self, presented: &str, peer_is_loopback: bool, from_page: bool) -> Option<String> {
        let ok = {
            let mut one_time = self.one_time.lock().expect("admin lock");
            let hit = one_time.as_ref().is_some_and(|h| ct_eq(h, &digest(&normalize_token(presented))));
            if hit {
                *one_time = None; // single use
            }
            hit
        } || (peer_is_loopback && self.launch_key.as_ref().is_some_and(|h| ct_eq(h, &digest(presented))))
            || (peer_is_loopback && from_page && self.redeem_ticket(presented));
        ok.then(|| self.new_session())
    }

    fn new_session(&self) -> String {
        let session = random_hex(32);
        let now = now_ms();
        let mut sessions = self.sessions.lock().expect("admin lock");
        sessions.retain(|_, exp| *exp > now);
        if sessions.len() >= MAX_SESSIONS {
            if let Some(oldest) = sessions.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| *k) {
                sessions.remove(&oldest);
            }
        }
        sessions.insert(digest(&session), now + SESSION_TTL_MS);
        session
    }

    /// Proof that this listener holds the launch key, for a caller that knows it too:
    /// `HMAC-SHA256(SHA-256(launch key), context ‖ nonce)`, hex. The desktop app checks this
    /// BEFORE it presents the key, so whoever answers on the port without the key learns
    /// nothing. Loopback binds only; the nonce is the caller's (32–128 hex characters).
    fn challenge(&self, nonce: &str) -> Option<String> {
        use hmac::Mac;
        let key = self.launch_key.as_ref()?;
        if !(32..=128).contains(&nonce.len()) || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(key).ok()?;
        mac.update(CHALLENGE_CONTEXT);
        mac.update(nonce.as_bytes());
        Some(mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect())
    }

    /// A fresh ticket (loopback binds only): good for one login from this machine within
    /// [`TICKET_TTL_MS`].
    fn mint_ticket(&self) -> Option<String> {
        if !self.loopback_only {
            return None;
        }
        let ticket = random_hex(32);
        let now = now_ms();
        let mut tickets = self.tickets.lock().expect("admin lock");
        tickets.retain(|_, exp| *exp > now);
        if tickets.len() >= MAX_TICKETS {
            if let Some(oldest) = tickets.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| *k) {
                tickets.remove(&oldest);
            }
        }
        tickets.insert(digest(&ticket), now + TICKET_TTL_MS);
        Some(ticket)
    }

    fn redeem_ticket(&self, presented: &str) -> bool {
        // Looked up by hash, so the comparison leaks nothing about a stored ticket.
        self.tickets.lock().expect("admin lock").remove(&digest(presented)).is_some_and(|exp| exp > now_ms())
    }

    fn authorized(&self, headers: &HeaderMap) -> bool {
        let Some(session) = cookie(headers) else { return false };
        self.sessions.lock().expect("admin lock").get(&digest(&session)).is_some_and(|exp| *exp > now_ms())
    }

    fn logout(&self, headers: &HeaderMap) {
        if let Some(session) = cookie(headers) {
            self.sessions.lock().expect("admin lock").remove(&digest(&session));
        }
    }
}

fn cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(COOKIE)?.strip_prefix('=').map(str::to_string))
}

#[derive(Clone)]
pub struct Admin {
    pub ctl: Arc<HostControl>,
    pub auth: Arc<AdminAuth>,
}

fn host_is_loopback(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else { return false };
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    matches!(name, "127.0.0.1" | "localhost" | "[::1]")
}

/// On a non-loopback bind: the `Host` the browser used must be an address or a local name —
/// never a public DNS name, which is what a DNS-rebinding page has to use. Local names: one
/// label (`tower`), `.local`, `.lan`, `.home`, `.home.arpa`, `.internal`, `.localdomain`,
/// plus whatever `SKWOD_ADMIN_HOSTS` names (comma-separated).
fn host_is_local_name(headers: &HeaderMap, extra: &[String]) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else { return false };
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((v6, _)) => return v6.parse::<std::net::Ipv6Addr>().is_ok(),
            None => return false,
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
            _ => host,
        }
    }
    .trim_end_matches('.')
    .to_ascii_lowercase();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return false;
    }
    if name.parse::<std::net::Ipv4Addr>().is_ok() || !name.contains('.') {
        return true;
    }
    const LOCAL: &[&str] = &[".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain"];
    LOCAL.iter().any(|s| name.ends_with(s)) || extra.iter().any(|h| h.eq_ignore_ascii_case(&name))
}

fn admin_hosts_from_env() -> Vec<String> {
    std::env::var("SKWOD_ADMIN_HOSTS").map(|v| v.split(',').map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|h| !h.is_empty()).collect()).unwrap_or_default()
}

/// The request names this very page as its `Origin` (a missing header does not count).
fn from_this_page(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else { return false };
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
    !host.is_empty() && origin.strip_prefix("http://") == Some(host)
}

/// `Origin`, when a browser sends one, must be this very page.
fn same_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else { return true };
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
    origin.strip_prefix("http://").or_else(|| origin.strip_prefix("https://")) == Some(host)
}

/// Gate + headers for every admin response.
async fn guard(State(admin): State<Admin>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let refused = |status: StatusCode, msg: &'static str| harden((status, Json(json!({ "error": msg }))).into_response());
    if admin.auth.loopback_only && !host_is_loopback(headers) {
        return refused(StatusCode::FORBIDDEN, "open this page as http://127.0.0.1");
    }
    if !admin.auth.loopback_only {
        if !host_is_local_name(headers, &admin_hosts_from_env()) {
            return refused(StatusCode::FORBIDDEN, "open this page by the server's address or local name (or add the name to SKWOD_ADMIN_HOSTS)");
        }
        // `local` access on a non-loopback bind: the port may well be reachable from the
        // network (host networking, a port published to the LAN); the page is not.
        let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
        if admin.auth.access == Access::Local && !peer.is_some_and(|p| admin.auth.is_local(p)) {
            return refused(
                StatusCode::FORBIDDEN,
                "This admin page only answers on the machine that runs Skwod. Open it through an SSH tunnel (see the guide), or set Admin page access to lan with an admin password.",
            );
        }
    }
    if req.method() != Method::GET {
        // A cross-site form/fetch cannot set a custom header without a CORS preflight, and this
        // listener never answers one.
        if req.method() != Method::POST || headers.get("x-skwod-admin").is_none() || !same_origin(headers) {
            return refused(StatusCode::FORBIDDEN, "forbidden");
        }
    }
    let public = matches!(req.uri().path(), "/" | "/admin.js" | "/admin.css" | "/admin/api/login" | "/admin/api/challenge" | "/favicon.ico");
    if !public && !admin.auth.authorized(headers) {
        return refused(StatusCode::UNAUTHORIZED, "sign in with the admin token");
    }
    harden(next.run(req).await)
}

fn harden(mut res: Response) -> Response {
    let h = res.headers_mut();
    for (name, value) in [
        ("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    res
}

pub fn router(admin: Admin) -> Router {
    Router::new()
        .route("/", get(|| async { ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], INDEX_HTML) }))
        .route("/admin.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], APP_JS) }))
        .route("/admin.css", get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS) }))
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        .route("/admin/api/login", post(login))
        .route("/admin/api/logout", post(logout))
        .route("/admin/api/status", get(status))
        .route("/admin/api/qr.svg", get(qr))
        .route("/admin/api/start", post(start))
        .route("/admin/api/stop", post(stop))
        .route("/admin/api/restart", post(restart))
        .route("/admin/api/invite", post(new_invite))
        .route("/admin/api/invite/off", post(invite_off))
        .route("/admin/api/local-discovery", post(local_discovery))
        .route("/admin/api/quit", post(quit))
        .route("/admin/api/ticket", post(ticket))
        .route("/admin/api/challenge", post(challenge))
        .layer(axum::middleware::from_fn_with_state(admin.clone(), guard))
        .with_state(admin)
}

#[derive(Deserialize)]
struct LoginReq {
    token: String,
}

async fn login(State(admin): State<Admin>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(req): Json<LoginReq>) -> Response {
    // The cheap credentials first, under their own loopback-only rules: no bucket, no wait.
    let mut session = admin.auth.login(&req.token, peer.ip().is_loopback(), from_this_page(&headers));
    if session.is_none() {
        if let Some(phc) = admin.auth.password.clone() {
            let (bucket, kind) = classify(admin.auth.access, peer.ip(), &local_peers_from_env(), default_gateway());
            match admin.auth.gate.attempt(bucket, kind, phc, req.token.clone()).await {
                Ok(true) => session = Some(admin.auth.new_session()),
                Ok(false) => {}
                Err(GateRefusal::InFlight) => return (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "a sign-in from your address is already being checked" }))).into_response(),
                Err(GateRefusal::Busy) => return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "10")], Json(json!({ "error": "busy, try again shortly" }))).into_response(),
            }
        }
    }
    match session {
        Some(session) => {
            let cookie = format!("{COOKIE}={session}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}", SESSION_TTL_MS / 1000);
            ([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true }))).into_response()
        }
        None if admin.auth.access == Access::Lan => (StatusCode::UNAUTHORIZED, Json(json!({ "error": "that is not the admin password" }))).into_response(),
        None if admin.auth.password.is_some() => (StatusCode::UNAUTHORIZED, Json(json!({ "error": "that is not the admin password or a valid token (each token works once — restart the server for a new one)" }))).into_response(),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "error": "that token is not valid (each token works once — restart the server for a new one)" }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ChallengeReq {
    nonce: String,
}

/// "Prove you are the server whose launch key I hold" — see [`AdminAuth::challenge`]. Needs no
/// session (it is asked before any credential is sent) and gives nothing to a caller without
/// the key. Loopback peers on a loopback bind only.
async fn challenge(State(admin): State<Admin>, ConnectInfo(peer): ConnectInfo<SocketAddr>, Json(req): Json<ChallengeReq>) -> Response {
    match admin.auth.challenge(&req.nonce).filter(|_| peer.ip().is_loopback()) {
        Some(proof) => Json(json!({ "proof": proof })).into_response(),
        None => (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" }))).into_response(),
    }
}

/// Desktop host app → browser hand-off: a signed-in caller gets a single-use key for the page
/// URL (`/#k=<ticket>`), which the page redeems with its own `Origin`. Loopback binds only.
async fn ticket(State(admin): State<Admin>) -> Response {
    match admin.auth.mint_ticket() {
        Some(ticket) => Json(json!({ "ticket": ticket })).into_response(),
        None => (StatusCode::FORBIDDEN, Json(json!({ "error": "only on this computer" }))).into_response(),
    }
}

async fn logout(State(admin): State<Admin>, headers: HeaderMap) -> Json<Value> {
    admin.auth.logout(&headers);
    Json(json!({ "ok": true }))
}

/// Is `peer` this computer — or, in a container, the machine running the container?
///
/// The admin page is plain HTTP. Whatever it sends to another machine crosses the network in
/// the clear, and the OWNER SETUP CODE makes whoever reads it first the owner of the skwod
/// (release audit M6). So that code goes only to:
/// - a loopback peer, and
/// - the container's default gateway: with the admin port published on `127.0.0.1` (the
///   shipped compose file), a browser on the Docker host arrives from the bridge gateway —
///   an address that never leaves that machine. Read from `/proc/net/route`; elsewhere there
///   is no such peer.
/// - anything the operator names in `SKWOD_ADMIN_LOCAL_PEERS` (addresses or CIDRs), for
///   setups this cannot see through.
///
/// The gateway counts ONLY with `local` access. There the host publishes 3477 on 127.0.0.1
/// alone, so traffic arriving from the gateway can only have started on the host itself. With
/// `lan` the port is published to the network, and Docker's userland proxy (docker-proxy: IPv6,
/// hairpin, setups without its iptables rules) hands the container every proxied LAN client
/// with the gateway as its source; trusting it there would make the whole LAN "this machine".
fn local_peer(access: Access, peer: std::net::IpAddr, extra: &[crate::client_key::IpNet], gateway: Option<std::net::Ipv4Addr>) -> bool {
    let peer = crate::client_key::canonical(peer);
    peer.is_loopback() || extra.iter().any(|n| n.contains(peer)) || (access == Access::Local && gateway.is_some_and(|gw| std::net::IpAddr::V4(gw) == peer))
}

fn local_peers_from_env() -> Vec<crate::client_key::IpNet> {
    std::env::var("SKWOD_ADMIN_LOCAL_PEERS").map(|v| crate::client_key::parse_trusted_proxies(&v)).unwrap_or_default()
}

/// The IPv4 default gateway, only when this process runs in a container (`/.dockerenv` or
/// `/run/.containerenv`) with a network of its own: on a bare host, and in a container on the
/// host's network (`--network host`, which sees the host's `docker0`), the gateway is the LAN's
/// router, not "this machine".
fn default_gateway() -> Option<std::net::Ipv4Addr> {
    if !std::path::Path::new("/.dockerenv").exists() && !std::path::Path::new("/run/.containerenv").exists() {
        return None;
    }
    if std::path::Path::new("/sys/class/net/docker0").exists() {
        return None;
    }
    bridge_gateway_from_route_table(&std::fs::read_to_string("/proc/net/route").ok()?)
}

/// The default gateway, only if it looks like a Docker bridge's: the container's own on-link
/// subnet (same interface, no gateway) contains it, and that subnet is one of Docker's default
/// bridge pools (inside 172.16.0.0/12, or 192.168.0.0/16 cut into /20 or larger). On br0
/// (macvlan/ipvlan) the gateway is the LAN's router on the LAN's subnet (a home /24), where
/// hairpin traffic from any LAN device could arrive from it: not "this machine". Custom
/// networks outside those pools need `SKWOD_ADMIN_LOCAL_PEERS`.
fn bridge_gateway_from_route_table(table: &str) -> Option<std::net::Ipv4Addr> {
    let routes: Vec<(String, u32, u32, u32)> = table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let c: Vec<&str> = line.split_whitespace().collect();
            let hex = |i: usize| c.get(i).and_then(|v| u32::from_str_radix(v, 16).ok()).map(|v| u32::from_be_bytes(v.to_le_bytes()));
            Some((c.first()?.to_string(), hex(1)?, hex(2)?, hex(7)?))
        })
        .collect();
    let (iface, _, gw, _) = routes.iter().find(|(_, dest, gw, _)| *dest == 0 && *gw != 0)?;
    let (_, net, _, mask) = routes.iter().find(|(i, dest, g, mask)| i == iface && *g == 0 && *mask != 0 && (gw & mask) == *dest)?;
    let prefix = mask.leading_ones();
    let in_pool = |pool: u32, pool_prefix: u32| prefix >= pool_prefix && (net & (u32::MAX << (32 - pool_prefix))) == pool;
    let docker_pool = prefix <= 20 && (in_pool(0xAC10_0000, 12) || in_pool(0xC0A8_0000, 16));
    docker_pool.then(|| std::net::Ipv4Addr::from(*gw))
}

/// The invite to show right now, if any: `(link, kind, expires_at)`. `local` = the caller is
/// on this machine ([`AdminAuth::is_local`]); the owner setup code is shown to nobody else.
async fn current_invite(ctl: &HostControl, local: bool) -> Option<(String, &'static str, Option<i64>)> {
    let st = ctl.status();
    if st.phase != Phase::Running {
        return None;
    }
    if !ctl.owner_claimed().await {
        if !local {
            return None;
        }
        let code = st.setup_code?;
        return Some((ctl.invite(Some(&code))?, "owner", None));
    }
    // The first space's standing invite link (never expires; the owner approves each person).
    match ctl.standing_invite().await {
        Ok(Some(code)) => Some((ctl.invite(Some(&code))?, "friend", None)),
        Ok(None) => Some((ctl.invite(None)?, "off", None)),
        Err(_) => Some((ctl.invite(None)?, "address", None)),
    }
}

/// May this signed-in caller see the owner setup link? This machine, always; anyone signed in
/// with the password on a page the operator put on the LAN (`lan` access).
fn may_see_owner_link(admin: &Admin, peer: std::net::IpAddr) -> bool {
    admin.auth.access == Access::Lan || admin.auth.is_local(peer)
}

async fn status(State(admin): State<Admin>, ConnectInfo(peer): ConnectInfo<SocketAddr>) -> Json<Value> {
    let local = may_see_owner_link(&admin, peer.ip());
    let ctl = &admin.ctl;
    let st = ctl.status();
    let count = |sql: &'static str| async move { sqlx::query_scalar::<_, i64>(sql).fetch_one(&ctl.state.db).await.unwrap_or(0) };
    let owner_claimed = ctl.owner_claimed().await;
    let voice = crate::livekit::status(&ctl.state).await;
    let invite = current_invite(ctl, local).await.map(|(link, kind, expires_at)| json!({ "link": link, "kind": kind, "expires_at": expires_at }));
    Json(json!({
        "phase": st.phase.as_str(),
        "problem": st.problem,
        "version": env!("CARGO_PKG_VERSION"),
        "owner_claimed": owner_claimed,
        // The unclaimed code is stored only as a hash; after a restart the page offers a new one.
        "needs_new_code": st.phase == Phase::Running && !owner_claimed && st.setup_code.is_none(),
        "invite": invite,
        // Invites nobody else can sign up with until the owner lets people in (or revokes the
        // invite): they have as many accounts waiting as an invite may. A count, never who.
        "invites_full": sqlx::query_scalar::<_, i64>(
            "SELECT CAST(count(*) AS BIGINT) FROM (SELECT s.invite_id FROM invite_signups s JOIN invites i ON i.id = s.invite_id
              WHERE i.status = 'active' AND NOT EXISTS(SELECT 1 FROM server_members m WHERE m.user_id = s.user_id)
              GROUP BY s.invite_id HAVING count(*) >= $1) AS full_invites")
            .bind(ctl.state.invite_pending_signups).fetch_one(&ctl.state.db).await.unwrap_or(0),
        "invite_waiting_cap": ctl.state.invite_pending_signups,
        // The owner setup code exists but is not sent over the network in the clear: open
        // this page on the host itself (or through an SSH tunnel) to see it.
        "setup_code_hidden": st.phase == Phase::Running && !owner_claimed && !local && st.setup_code.is_some(),
        // Counts only: the admin page never learns who.
        "members": count("SELECT count(*) FROM users WHERE kind = 'user'").await,
        "online": ctl.state.ws_conns.lock().await.len(),
        "spaces": count("SELECT count(*) FROM servers").await,
        "voice": voice.phase == crate::livekit::VoicePhase::On,
        "voice_status": voice.phase.as_str(),
        "voice_reason": voice.reason.code(),
        // Only its name, so the host can see what calls use; the owner clears it in the app.
        "voice_server": crate::livekit::external_url(&ctl.state).await.and_then(|u| url::Url::parse(&u).ok()?.host_str().map(str::to_string)),
        "p2p": st.p2p,
        "local_discovery": st.local_discovery,
        "public_fallback": ctl.state.p2p.get().map(|p| p.public_fallback),
        "local_only": admin.auth.loopback_only,
        "access": admin.auth.access.as_str(),
        "password": admin.auth.password.is_some(),
    }))
}

async fn qr(State(admin): State<Admin>, ConnectInfo(peer): ConnectInfo<SocketAddr>) -> Response {
    let Some((link, _, _)) = current_invite(&admin.ctl, may_see_owner_link(&admin, peer.ip())).await else { return StatusCode::NOT_FOUND.into_response() };
    match qrcode::QrCode::new(link.as_bytes()) {
        Ok(code) => {
            let svg = code.render::<qrcode::render::svg::Color>().min_dimensions(240, 240).quiet_zone(true).build();
            ([(header::CONTENT_TYPE, "image/svg+xml")], svg).into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn outcome(result: Result<(), String>) -> Response {
    match result {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    }
}

async fn start(State(admin): State<Admin>) -> Response {
    let ctl = admin.ctl.clone();
    // Detached: the click must not be cancelled half-way if the browser tab goes away.
    let res = tokio::spawn(async move {
        ctl.start().await?;
        // Unclaimed and the code is not in memory (a restart since it was shown): make a new one.
        if !ctl.owner_claimed().await && ctl.status().setup_code.is_none() && crate::join::signup_requires_code(&ctl.state).await.unwrap_or(false) {
            ctl.rotate_setup_code().await.map_err(str::to_string)?;
        }
        Ok(())
    })
    .await
    .unwrap_or_else(|_| Err("start was interrupted".to_string()));
    outcome(res)
}

async fn stop(State(admin): State<Admin>) -> Response {
    let ctl = admin.ctl.clone();
    let _ = tokio::spawn(async move { ctl.stop(true).await }).await;
    outcome(Ok(()))
}

async fn restart(State(admin): State<Admin>) -> Response {
    let ctl = admin.ctl.clone();
    outcome(tokio::spawn(async move { ctl.restart().await }).await.unwrap_or_else(|_| Err("restart was interrupted".to_string())))
}

/// A fresh link: a new owner setup code while unclaimed; after that, Reset (or Turn on) the first
/// space's standing invite link, whose old code then stops working.
async fn new_invite(State(admin): State<Admin>) -> Response {
    let res = if admin.ctl.owner_claimed().await {
        admin.ctl.reset_standing_invite().await.map(|_| ())
    } else {
        admin.ctl.rotate_setup_code().await.map(|_| ())
    };
    outcome(res.map_err(str::to_string))
}

/// Turn off the standing invite link: its code stops working until the next Reset / Turn on.
async fn invite_off(State(admin): State<Admin>) -> Response {
    outcome(admin.ctl.turn_off_standing_invite().await.map_err(str::to_string))
}

#[derive(Deserialize)]
struct Toggle {
    enabled: bool,
}

/// "Let people on this Wi-Fi find my server faster" — opt-in LAN announcement.
async fn local_discovery(State(admin): State<Admin>, Json(req): Json<Toggle>) -> Response {
    let ctl = admin.ctl.clone();
    outcome(tokio::spawn(async move { ctl.set_local_discovery(req.enabled).await }).await.unwrap_or_else(|_| Err("interrupted".to_string())))
}

/// End the whole process cleanly (the desktop host app's Quit). Local page only.
async fn quit(State(admin): State<Admin>) -> Response {
    if !admin.auth.loopback_only {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "stop the container instead" }))).into_response();
    }
    admin.ctl.quit.notify_one();
    outcome(Ok(()))
}

/// Bind the admin page and announce how to get in. `listen` is `ip:port`.
pub async fn serve(ctl: Arc<HostControl>, listen: &str, data: &Path) -> Result<tokio::task::JoinHandle<()>, String> {
    let addr: SocketAddr = listen.parse().map_err(|_| format!("admin listen address {listen:?} is not ip:port"))?;
    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("cannot bind the admin page on {addr}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let loopback_only = addr.ip().is_loopback();
    let env = take_env();
    let password = settle_password(data, env.password);
    let access = resolve_access(env.access.as_deref(), password.is_some());
    if access == Access::Lan && loopback_only {
        println!("[skwod] SKWOD_ADMIN_ACCESS=lan, but the admin page listens on {addr} (SKWOD_ADMIN_LISTEN): this machine only.");
    }
    let (auth, token, launch) = AdminAuth::with(loopback_only, access, password);
    let launch_file = data.join(LAUNCH_FILE);
    let _ = std::fs::remove_file(&launch_file);
    if loopback_only {
        println!("[skwod] Admin page: http://{addr}/   (this computer only)");
        if let Some(key) = launch {
            // The desktop host app opens this; the key rides in the fragment, which browsers
            // never send to a server or put in a Referer.
            // Second line: who wrote this, so the app can tell a live server from a stale file.
            if let Err(e) = write_private(&launch_file, &format!("http://{addr}/#k={key}\npid={}\n", std::process::id())) {
                tracing::warn!(error = %e, "could not write the admin launch file");
            }
        }
    } else if access == Access::Lan {
        println!("[skwod] Admin page: http://<this machine's address>:{}/   (your network; sign in with the admin password)", addr.port());
    } else {
        println!("[skwod] Admin page: port {} on this machine only (SSH tunnel: http://127.0.0.1:{}/)", addr.port(), addr.port());
    }
    if let Some(token) = token {
        println!("[skwod] One-time admin token: {token}");
        println!("[skwod] (works once; restart for a new one)");
    }
    let app = router(Admin { ctl, auth: Arc::new(auth) });
    Ok(tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    }))
}

fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    // `mode` applies only when the file is created: an existing file keeps its mode otherwise.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn admin(loopback_only: bool) -> (Router, Arc<HostControl>, String, Option<String>, tempfile::TempDir) {
        let state = crate::tests::test_state().await;
        let dir = tempfile::tempdir().unwrap();
        let api = crate::api::router(state.clone());
        // p2p off: these tests are about the page, not the network.
        let ctl = Arc::new(HostControl::new(state, api, dir.path().to_path_buf(), None));
        let (auth, token, launch) = AdminAuth::new(loopback_only);
        (router(Admin { ctl: ctl.clone(), auth: Arc::new(auth) }), ctl, token, launch, dir)
    }

    struct Call<'a> {
        method: &'a str,
        path: &'a str,
        cookie: Option<&'a str>,
        body: Option<Value>,
        host: &'a str,
        peer: &'a str,
        header: bool,
        origin: Option<&'a str>,
    }

    impl<'a> Call<'a> {
        fn new(method: &'a str, path: &'a str) -> Self {
            Self { method, path, cookie: None, body: None, host: "127.0.0.1:3477", peer: "127.0.0.1:50000", header: true, origin: None }
        }
    }

    async fn call(app: &Router, c: Call<'_>) -> (StatusCode, HeaderMap, Value) {
        let mut req = axum::http::Request::builder().method(c.method).uri(c.path).header(header::HOST, c.host);
        if c.header {
            req = req.header("x-skwod-admin", "1");
        }
        if let Some(o) = c.origin {
            req = req.header(header::ORIGIN, o);
        }
        if let Some(ck) = c.cookie {
            req = req.header(header::COOKIE, format!("{COOKIE}={ck}"));
        }
        let mut req = match c.body {
            Some(v) => req.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
            None => req.body(Body::empty()).unwrap(),
        };
        req.extensions_mut().insert(ConnectInfo(c.peer.parse::<SocketAddr>().unwrap()));
        let res = app.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, headers, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn session_of(headers: &HeaderMap) -> String {
        let set = headers.get(header::SET_COOKIE).unwrap().to_str().unwrap();
        assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
        set.split(';').next().unwrap().split_once('=').unwrap().1.to_string()
    }

    async fn login(app: &Router, token: &str) -> String {
        let (status, headers, _) = call(app, Call { body: Some(json!({ "token": token })), ..Call::new("POST", "/admin/api/login") }).await;
        assert_eq!(status, StatusCode::OK);
        session_of(&headers)
    }

    #[tokio::test]
    async fn the_token_works_once_and_everything_else_needs_the_session() {
        let (app, _ctl, token, _launch, _dir) = admin(false).await;
        // The page shell is public; the data is not.
        assert_eq!(call(&app, Call::new("GET", "/")).await.0, StatusCode::OK);
        for path in ["/admin/api/status", "/admin/api/qr.svg"] {
            assert_eq!(call(&app, Call::new("GET", path)).await.0, StatusCode::UNAUTHORIZED, "{path}");
        }
        for path in ["/admin/api/start", "/admin/api/stop", "/admin/api/restart", "/admin/api/invite", "/admin/api/quit", "/admin/api/local-discovery"] {
            assert_eq!(call(&app, Call::new("POST", path)).await.0, StatusCode::UNAUTHORIZED, "{path}");
        }
        let wrong = Call { body: Some(json!({ "token": "AAAAA-AAAAA-AAAAA-AAAAA" })), ..Call::new("POST", "/admin/api/login") };
        assert_eq!(call(&app, wrong).await.0, StatusCode::UNAUTHORIZED);
        // Typed sloppily (lower case, spaces) still works — once.
        let session = login(&app, &token.to_lowercase().replace('-', " ")).await;
        let again = Call { body: Some(json!({ "token": token })), ..Call::new("POST", "/admin/api/login") };
        assert_eq!(call(&app, again).await.0, StatusCode::UNAUTHORIZED, "one-time means one time");
        let (status, _, body) = call(&app, Call { cookie: Some(&session), ..Call::new("GET", "/admin/api/status") }).await;
        assert_eq!((status, body["phase"].as_str()), (StatusCode::OK, Some("stopped")));
        assert_eq!(call(&app, Call { cookie: Some("deadbeef"), ..Call::new("GET", "/admin/api/status") }).await.0, StatusCode::UNAUTHORIZED);
        // Logout kills the session.
        assert_eq!(call(&app, Call { cookie: Some(&session), ..Call::new("POST", "/admin/api/logout") }).await.0, StatusCode::OK);
        assert_eq!(call(&app, Call { cookie: Some(&session), ..Call::new("GET", "/admin/api/status") }).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn cross_site_requests_and_rebinding_are_refused() {
        let (app, _ctl, token, launch, _dir) = admin(true).await;
        let session = login(&app, &token).await;
        let authed = |method: &'static str, path: &'static str| Call { cookie: Some(&session), ..Call::new(method, path) };
        // No custom header (what a cross-site <form> or no-cors fetch can send).
        assert_eq!(call(&app, Call { header: false, ..authed("POST", "/admin/api/stop") }).await.0, StatusCode::FORBIDDEN);
        // A foreign Origin.
        assert_eq!(call(&app, Call { origin: Some("http://evil.example"), ..authed("POST", "/admin/api/stop") }).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, Call { origin: Some("http://127.0.0.1:3477"), ..authed("POST", "/admin/api/stop") }).await.0, StatusCode::OK);
        // DNS rebinding: the browser thinks it is talking to evil.example.
        assert_eq!(call(&app, Call { host: "evil.example:3477", ..authed("GET", "/admin/api/status") }).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, Call { host: "evil.example:3477", ..Call::new("GET", "/") }).await.0, StatusCode::FORBIDDEN);
        // Only GET and POST exist.
        assert_eq!(call(&app, authed("DELETE", "/admin/api/status")).await.0, StatusCode::FORBIDDEN);
        // The launch key (desktop app) is reusable — from this machine only.
        let key = launch.unwrap();
        for _ in 0..2 {
            let (status, _, _) = call(&app, Call { body: Some(json!({ "token": key })), ..Call::new("POST", "/admin/api/login") }).await;
            assert_eq!(status, StatusCode::OK);
        }
        let remote = Call { body: Some(json!({ "token": key })), peer: "192.168.1.50:40000", ..Call::new("POST", "/admin/api/login") };
        assert_eq!(call(&app, remote).await.0, StatusCode::UNAUTHORIZED);
        // Every response carries the hardening headers.
        let (_, headers, _) = call(&app, Call::new("GET", "/")).await;
        assert!(headers.get("content-security-policy").unwrap().to_str().unwrap().contains("script-src 'self'"));
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert!(headers.get("access-control-allow-origin").is_none());
    }

    /// A loopback-bound page whose auth state the test can reach.
    async fn local_admin() -> (Router, Arc<AdminAuth>, String, tempfile::TempDir) {
        let state = crate::tests::test_state().await;
        let dir = tempfile::tempdir().unwrap();
        let ctl = Arc::new(HostControl::new(state.clone(), crate::api::router(state), dir.path().to_path_buf(), None));
        let (auth, _token, launch) = AdminAuth::new(true);
        let auth = Arc::new(auth);
        (router(Admin { ctl, auth: auth.clone() }), auth, launch.unwrap(), dir)
    }

    #[tokio::test]
    async fn the_listener_proves_it_holds_the_launch_key_before_any_credential_is_sent() {
        use hmac::Mac;
        let (app, _auth, launch, _dir) = local_admin().await;
        let nonce = "0123456789abcdef".repeat(4);
        let ask = |nonce: &str, peer: &'static str| Call { body: Some(json!({ "nonce": nonce })), peer, ..Call::new("POST", "/admin/api/challenge") };
        // No session needed; the answer is what only a holder of the key can compute.
        let (status, _, body) = call(&app, ask(&nonce, "127.0.0.1:50000")).await;
        assert_eq!(status, StatusCode::OK);
        let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(&digest(&launch)).unwrap();
        mac.update(b"skwod-admin-challenge-v1:");
        mac.update(nonce.as_bytes());
        let expected: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(body["proof"], expected.as_str());
        // A different nonce gives a different proof (no replaying an old answer).
        let (_, _, other) = call(&app, ask(&"f".repeat(64), "127.0.0.1:50000")).await;
        assert_ne!(other["proof"], body["proof"]);
        // The proof is not the key and does not sign in.
        assert_ne!(expected, launch);
        let try_it = Call { body: Some(json!({ "token": expected })), ..Call::new("POST", "/admin/api/login") };
        assert_eq!(call(&app, try_it).await.0, StatusCode::UNAUTHORIZED);
        // Malformed nonces, other machines, and LAN-bound pages (no launch key) get nothing.
        for bad in ["", "short", &"g".repeat(64), &"a".repeat(200)] {
            assert_eq!(call(&app, ask(bad, "127.0.0.1:50000")).await.0, StatusCode::FORBIDDEN, "{bad}");
        }
        assert_eq!(call(&app, ask(&nonce, "192.168.1.50:40000")).await.0, StatusCode::FORBIDDEN);
        let (lan, _ctl, _token, _launch, _dir) = admin(false).await;
        let c = Call { host: "tower.local:3477", peer: "192.168.1.50:40000", body: Some(json!({ "nonce": nonce })), ..Call::new("POST", "/admin/api/challenge") };
        assert_eq!(call(&lan, c).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_launch_file_names_the_process_that_wrote_it() {
        let state = crate::tests::test_state().await;
        let dir = tempfile::tempdir().unwrap();
        let ctl = Arc::new(HostControl::new(state.clone(), crate::api::router(state), dir.path().to_path_buf(), None));
        let task = serve(ctl, "127.0.0.1:0", dir.path()).await.unwrap();
        let text = std::fs::read_to_string(dir.path().join(LAUNCH_FILE)).unwrap();
        let mut lines = text.lines();
        let url = lines.next().unwrap();
        assert!(url.starts_with("http://127.0.0.1:") && url.contains("/#k="), "{url}");
        assert_eq!(lines.next(), Some(format!("pid={}", std::process::id()).as_str()));
        assert_eq!(lines.next(), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.path().join(LAUNCH_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        task.abort();
    }

    #[tokio::test]
    async fn a_ticket_signs_a_browser_in_once_from_this_machine_only() {
        let (app, _auth, launch, _dir) = local_admin().await;
        let session = login(&app, &launch).await;
        // Needs a session.
        assert_eq!(call(&app, Call::new("POST", "/admin/api/ticket")).await.0, StatusCode::UNAUTHORIZED);
        let mint = || async {
            let (status, _, body) = call(&app, Call { cookie: Some(&session), ..Call::new("POST", "/admin/api/ticket") }).await;
            assert_eq!(status, StatusCode::OK);
            body["ticket"].as_str().unwrap().to_string()
        };
        let ticket = mint().await;
        assert_eq!(ticket.len(), 64);
        const PAGE: &str = "http://127.0.0.1:3477";
        // Not from another machine, not without the page's Origin (a local process that read the
        // ticket somewhere and replays it with curl), not with someone else's Origin — and none
        // of those attempts burns it.
        let attempt = |peer: &'static str, origin: Option<&'static str>| Call { body: Some(json!({ "token": ticket })), peer, origin, ..Call::new("POST", "/admin/api/login") };
        assert_eq!(call(&app, attempt("192.168.1.50:40000", Some(PAGE))).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&app, attempt("127.0.0.1:50000", None)).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&app, attempt("127.0.0.1:50000", Some("http://127.0.0.1:9999"))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, attempt("127.0.0.1:50000", Some("null"))).await.0, StatusCode::FORBIDDEN);
        // …once from the page, never twice.
        let (status, headers, _) = call(&app, attempt("127.0.0.1:50000", Some(PAGE))).await;
        assert_eq!(status, StatusCode::OK);
        let browser = session_of(&headers);
        assert_eq!(call(&app, Call { cookie: Some(&browser), ..Call::new("GET", "/admin/api/status") }).await.0, StatusCode::OK);
        assert_eq!(call(&app, attempt("127.0.0.1:50000", Some(PAGE))).await.0, StatusCode::UNAUTHORIZED);
        // It lives ten seconds: one that has aged out is refused (and gone).
        assert_eq!(TICKET_TTL_MS, 10_000);
        let old = mint().await;
        for exp in _auth.tickets.lock().unwrap().values_mut() {
            *exp = now_ms() - 1;
        }
        let aged = Call { body: Some(json!({ "token": old })), origin: Some(PAGE), ..Call::new("POST", "/admin/api/login") };
        assert_eq!(call(&app, aged).await.0, StatusCode::UNAUTHORIZED);
        assert!(_auth.tickets.lock().unwrap().is_empty());
        // A LAN-bound page never mints tickets.
        let (lan, _ctl, _token, _dir) = admin_with(Access::Lan, Some(PW)).await;
        let c = Call { host: "tower.local:3477", peer: "192.168.1.50:40000", body: Some(json!({ "token": PW })), ..Call::new("POST", "/admin/api/login") };
        let lan_session = session_of(&call(&lan, c).await.1);
        let c = Call { host: "tower.local:3477", peer: "192.168.1.50:40000", cookie: Some(&lan_session), ..Call::new("POST", "/admin/api/ticket") };
        assert_eq!(call(&lan, c).await.0, StatusCode::FORBIDDEN);
    }

    /// A page on a non-loopback bind with an access mode and (optionally) an admin password.
    async fn admin_with(access: Access, password: Option<&str>) -> (Router, Arc<HostControl>, Option<String>, tempfile::TempDir) {
        let state = crate::tests::test_state().await;
        let dir = tempfile::tempdir().unwrap();
        let ctl = Arc::new(HostControl::new(state.clone(), crate::api::router(state), dir.path().to_path_buf(), None));
        let phc = password.map(|p| crate::auth::hash_secret(p).unwrap());
        let (auth, token, launch) = AdminAuth::with(false, access, phc);
        assert!(launch.is_none(), "a non-loopback page has no launch key");
        (router(Admin { ctl: ctl.clone(), auth: Arc::new(auth) }), ctl, token, dir)
    }

    const PW: &str = "correct horse battery";

    #[tokio::test]
    async fn a_lan_page_needs_the_password_and_cannot_quit_the_process() {
        let (app, _ctl, token, _dir) = admin_with(Access::Lan, Some(PW)).await;
        assert!(token.is_none(), "lan access has no one-time token");
        let lan = |method: &'static str, path: &'static str| Call { host: "192.168.1.20:3477", peer: "192.168.1.50:40000", ..Call::new(method, path) };
        assert_eq!(call(&app, lan("GET", "/")).await.0, StatusCode::OK);
        assert_eq!(call(&app, lan("GET", "/admin/api/status")).await.0, StatusCode::UNAUTHORIZED);
        let (status, _, body) = call(&app, Call { body: Some(json!({ "token": "not the password" })), ..lan("POST", "/admin/api/login") }).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!body.to_string().contains(PW));
        let (status, headers, _) = call(&app, Call { body: Some(json!({ "token": PW })), ..lan("POST", "/admin/api/login") }).await;
        assert_eq!(status, StatusCode::OK);
        let session = session_of(&headers);
        let (_, _, st) = call(&app, Call { cookie: Some(&session), ..lan("GET", "/admin/api/status") }).await;
        assert_eq!((st["access"].as_str(), st["password"].as_bool()), (Some("lan"), Some(true)));
        assert_eq!(call(&app, Call { cookie: Some(&session), ..lan("POST", "/admin/api/quit") }).await.0, StatusCode::FORBIDDEN);
        // DNS rebinding: a public name is refused, an address or a local name is not.
        for host in ["evil.example:3477", "192.168.1.20.nip.io:3477", "attacker.com"] {
            assert_eq!(call(&app, Call { host, ..lan("GET", "/") }).await.0, StatusCode::FORBIDDEN, "{host}");
        }
        for host in ["tower:3477", "tower.local:3477", "tower.home.arpa", "[fe80::1]:3477", "192.168.1.20"] {
            assert_eq!(call(&app, Call { host, ..lan("GET", "/") }).await.0, StatusCode::OK, "{host}");
        }
    }

    /// `local` access on a non-loopback bind (a container's 0.0.0.0, host networking): the port
    /// may be reachable from the LAN, the page is not — whatever the credential.
    #[tokio::test]
    async fn local_access_refuses_every_peer_that_is_not_this_machine() {
        let (app, _ctl, token, _dir) = admin_with(Access::Local, Some(PW)).await;
        let token = token.expect("local access prints a token");
        let lan = |method: &'static str, path: &'static str| Call { host: "192.168.1.20:3477", peer: "192.168.1.50:40000", ..Call::new(method, path) };
        assert_eq!(call(&app, lan("GET", "/")).await.0, StatusCode::FORBIDDEN);
        for credential in [token.as_str(), PW] {
            let c = Call { body: Some(json!({ "token": credential })), ..lan("POST", "/admin/api/login") };
            assert_eq!(call(&app, c).await.0, StatusCode::FORBIDDEN);
        }
        // Through the tunnel (loopback): the password works, and the token still does too.
        let here = |body: &str| Call { body: Some(json!({ "token": body })), ..Call::new("POST", "/admin/api/login") };
        assert_eq!(call(&app, here(PW)).await.0, StatusCode::OK);
        assert_eq!(call(&app, here(PW)).await.0, StatusCode::OK, "the password is not single-use");
        assert_eq!(call(&app, here(&token)).await.0, StatusCode::OK);
        assert_eq!(call(&app, here(&token)).await.0, StatusCode::UNAUTHORIZED, "the token is");
    }

    /// Release audit M6: the owner setup code never crosses the network in the clear, and
    /// one device on the LAN cannot lock the host out of signing in.
    #[tokio::test]
    async fn m6_the_owner_setup_code_goes_to_this_machine_only_and_login_attempts_are_counted_per_peer() {
        let (app, ctl, _token, _dir) = admin_with(Access::Lan, Some(PW)).await;
        let lan = |method: &'static str, path: &'static str| Call { host: "tower.local:3477", peer: "192.168.1.50:40000", ..Call::new(method, path) };
        // Wrong passwords from one LAN device use up THAT device's attempts, nobody else's.
        for _ in 0..PEER_FAILURES {
            let c = Call { peer: "192.168.1.66:40000", body: Some(json!({ "token": "wrong" })), ..lan("POST", "/admin/api/login") };
            assert_eq!(call(&app, c).await.0, StatusCode::UNAUTHORIZED);
        }
        let (status, headers, _) = call(&app, Call { body: Some(json!({ "token": PW })), ..lan("POST", "/admin/api/login") }).await;
        assert_eq!(status, StatusCode::OK, "the host signs in from another address");
        let session = session_of(&headers);
        assert_eq!(call(&app, Call { cookie: Some(&session), ..lan("POST", "/admin/api/start") }).await.0, StatusCode::OK);
        assert!(ctl.status().setup_code.is_some());
        // `lan` access: the operator put the page on their network on purpose, so a caller
        // signed in with the password sees the owner setup code (no SSH needed).
        let (_, _, st) = call(&app, Call { cookie: Some(&session), ..lan("GET", "/admin/api/status") }).await;
        assert_eq!(st["setup_code_hidden"], false, "{st}");
        // Everywhere else, only this machine gets it.
        assert!(current_invite(&ctl, false).await.is_none());
    }

    /// No refusal for the right password: a backed-off address only waits, others don't at all.
    #[tokio::test]
    async fn a_backed_off_address_waits_and_others_are_not_affected() {
        let (app, _ctl, _token, _dir) = admin_with(Access::Lan, Some(PW)).await;
        let attempt = |peer: &'static str, pw: &'static str| Call { host: "tower.local:3477", peer, body: Some(json!({ "token": pw })), ..Call::new("POST", "/admin/api/login") };
        for _ in 0..PEER_FAILURES {
            assert_eq!(call(&app, attempt("192.168.2.9:40000", "wrong")).await.0, StatusCode::UNAUTHORIZED);
        }
        let start = std::time::Instant::now();
        assert_eq!(call(&app, attempt("192.168.2.9:40001", PW)).await.0, StatusCode::OK, "the right password gets in");
        assert!(start.elapsed() >= std::time::Duration::from_millis(900), "after its backoff: {:?}", start.elapsed());
        for _ in 0..PEER_FAILURES {
            assert_eq!(call(&app, attempt("192.168.2.9:40000", "wrong")).await.0, StatusCode::UNAUTHORIZED);
        }
        let start = std::time::Instant::now();
        assert_eq!(call(&app, attempt("192.168.1.50:40000", PW)).await.0, StatusCode::OK, "another address");
        assert_eq!(call(&app, attempt("127.0.0.1:50000", PW)).await.0, StatusCode::OK, "this machine");
        assert!(start.elapsed() < std::time::Duration::from_millis(900), "neither waited: {:?}", start.elapsed());
    }

    fn spend_global_budget(gate: &LoginGate) {
        for i in 0..GLOBAL_FAILURES {
            gate.begin(format!("10.1.{}.1", i / PEER_FAILURES), PeerKind::Remote).unwrap().finish(false);
        }
    }

    /// A verifier for tests: `true` for [`PW`]; with a gate channel, each call first waits for a
    /// `()` (and reports that it started).
    fn test_verifier(hold: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>) -> Verifier {
        let hold = hold.map(std::sync::Mutex::new);
        Arc::new(move |presented: &str, _phc: &str| {
            if let Some(h) = &hold {
                let h = h.lock().unwrap();
                h.0.send(()).unwrap();
                h.1.recv().unwrap();
            }
            presented == PW
        })
    }

    #[test]
    fn peers_are_bucketed_by_ipv4_address_and_ipv6_64() {
        let b = |s: &str| peer_bucket(s.parse().unwrap());
        assert_eq!(b("192.168.1.5"), "192.168.1.5");
        assert_ne!(b("192.168.1.5"), b("192.168.1.6"));
        assert_eq!(b("::ffff:10.0.0.7"), "10.0.0.7");
        assert_eq!(b("2001:db8:0:1::1"), b("2001:db8:0:1:ffff:ffff:ffff:ffff"));
        assert_ne!(b("2001:db8:0:1::1"), b("2001:db8:0:2::1"));
        assert_ne!(b("fd12:3456:789a:1::1"), b("fd12:3456:789a:1::2"), "unique-local: one address each");
        assert_ne!(b("fe80::1"), b("fe80::2"), "link-local: one address each");
        let gw = Some("172.17.0.1".parse().unwrap());
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let named = crate::client_key::parse_trusted_proxies("10.9.0.0/24");
        assert_eq!(classify(Access::Lan, ip("127.0.0.1"), &named, gw), ("127.0.0.1".into(), PeerKind::Local));
        assert_eq!(classify(Access::Lan, ip("10.9.0.7"), &named, gw), ("10.9.0.7".into(), PeerKind::Local), "loopback, named peers and the gateway are separate buckets");
        assert_eq!(classify(Access::Local, ip("172.17.0.1"), &[], gw), ("172.17.0.1".into(), PeerKind::Local));
        assert_eq!(classify(Access::Lan, ip("172.17.0.1"), &[], gw), ("172.17.0.1".into(), PeerKind::Shared));
        assert_eq!(classify(Access::Lan, ip("2001:db8:0:1::5"), &[], gw).1, PeerKind::Remote);
    }

    #[tokio::test(start_paused = true)]
    async fn a_bucket_holds_one_attempt_and_backs_off_by_waiting_and_a_shared_one_never_does() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        let first = gate.begin("192.168.1.5".into(), PeerKind::Remote).unwrap();
        assert_eq!(gate.begin("192.168.1.5".into(), PeerKind::Remote).err(), Some(GateRefusal::InFlight), "one attempt per bucket");
        assert!(gate.begin("192.168.1.6".into(), PeerKind::Remote).is_ok(), "other buckets are not affected");
        first.finish(false);
        for _ in 1..PEER_FAILURES {
            assert_eq!(gate.attempt("192.168.1.5".into(), PeerKind::Remote, "phc".into(), "wrong".into()).await, Ok(false));
        }
        let start = tokio::time::Instant::now();
        assert_eq!(gate.attempt("192.168.1.5".into(), PeerKind::Remote, "phc".into(), "wrong".into()).await, Ok(false));
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(1), "waited 1 s");
        let start = tokio::time::Instant::now();
        assert_eq!(gate.attempt("192.168.1.5".into(), PeerKind::Remote, "phc".into(), PW.into()).await, Ok(true), "the right password, delayed, not refused");
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(2));
        let start = tokio::time::Instant::now();
        assert_eq!(gate.attempt("192.168.1.5".into(), PeerKind::Remote, "phc".into(), "wrong".into()).await, Ok(false));
        assert!(start.elapsed().is_zero(), "success cleared the bucket");
        // The shared (gateway) bucket: no per-peer backoff, no in-flight limit.
        let held = gate.begin("172.17.0.1".into(), PeerKind::Shared).unwrap();
        for _ in 0..PEER_FAILURES * 2 {
            gate.begin("172.17.0.1".into(), PeerKind::Shared).unwrap().finish(false);
        }
        let start = tokio::time::Instant::now();
        assert_eq!(gate.attempt("172.17.0.1".into(), PeerKind::Shared, "phc".into(), PW.into()).await, Ok(true));
        assert!(start.elapsed().is_zero());
        drop(held);
    }

    /// The cheap, loopback-only credentials are checked before any bucket.
    #[tokio::test]
    async fn loopback_tokens_work_while_the_buckets_are_backed_off() {
        let (app, _ctl, token, _dir) = admin_with(Access::Local, Some(PW)).await;
        let here = |body: &str| Call { body: Some(json!({ "token": body })), ..Call::new("POST", "/admin/api/login") };
        for _ in 0..LOCAL_FAILURES {
            assert_eq!(call(&app, here("wrong password")).await.0, StatusCode::UNAUTHORIZED);
        }
        let start = std::time::Instant::now();
        assert_eq!(call(&app, here(&token.unwrap())).await.0, StatusCode::OK, "the one-time token");
        assert!(start.elapsed() < std::time::Duration::from_secs(1), "without waiting for the backed-off bucket");
    }

    #[tokio::test(start_paused = true)]
    async fn this_machine_signs_in_at_once_while_the_network_is_saturated_and_out_of_budget() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        spend_global_budget(&gate);
        let _held: Vec<_> = (0..REMOTE_VERIFY_SLOTS).map(|_| gate.0.remote.clone().try_acquire_owned().unwrap()).collect();
        let _tarpit = gate.0.tarpit.clone().try_acquire_owned().unwrap();
        let start = tokio::time::Instant::now();
        assert_eq!(gate.attempt("127.0.0.1".into(), PeerKind::Local, "phc".into(), PW.into()).await, Ok(true));
        assert!(start.elapsed().is_zero(), "no tarpit, own slots");
        assert_eq!(gate.0.state.lock().unwrap().global_failures.len(), GLOBAL_FAILURES, "local attempts do not touch the network's budget");
    }

    #[tokio::test(start_paused = true)]
    async fn out_of_budget_the_network_is_tarpitted_but_the_right_password_still_gets_in() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        spend_global_budget(&gate);
        let start = tokio::time::Instant::now();
        assert_eq!(gate.attempt("192.168.1.50".into(), PeerKind::Remote, "phc".into(), PW.into()).await, Ok(true));
        assert_eq!(start.elapsed(), TARPIT_BASE, "delayed, not refused");
        // Many addresses guessing at once: one guess per tarpit interval, whatever the crowd.
        let start = tokio::time::Instant::now();
        let guesses = TARPIT_QUEUE as u32;
        let tasks: Vec<_> = (0..guesses)
            .map(|i| {
                let gate = gate.clone();
                tokio::spawn(async move { gate.attempt(format!("192.168.3.{i}"), PeerKind::Remote, "phc".into(), "wrong guess".into()).await })
            })
            .collect();
        for t in tasks {
            assert_eq!(t.await.unwrap(), Ok(false));
        }
        assert!(start.elapsed() >= TARPIT_BASE * guesses, "bounded guess rate: {:?}", start.elapsed());
    }

    /// Requests dropped while they wait in the tarpit reserve nothing: the next one waits one
    /// interval from the last COMPLETED verification, not behind the dropped ones. Each dropped
    /// attempt counts as a failure for its bucket.
    #[tokio::test(start_paused = true)]
    async fn dropped_tarpit_waiters_leak_no_turns() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        spend_global_budget(&gate);
        let waiters: Vec<_> = (0..TARPIT_QUEUE - 2)
            .map(|i| {
                let gate = gate.clone();
                tokio::spawn(async move { gate.attempt(format!("192.168.4.{i}"), PeerKind::Remote, "phc".into(), PW.into()).await })
            })
            .collect();
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        for w in &waiters {
            w.abort();
        }
        for w in waiters {
            let _ = w.await;
        }
        assert_eq!(gate.0.state.lock().unwrap().buckets["192.168.4.3"].failures.len(), 1, "a dropped attempt is a failure");
        assert!(gate.begin("192.168.4.3".into(), PeerKind::Remote).is_ok(), "and frees its bucket");
        let start = tokio::time::Instant::now();
        assert_eq!(gate.attempt("192.168.1.50".into(), PeerKind::Remote, "phc".into(), PW.into()).await, Ok(true));
        assert!(start.elapsed() <= TARPIT_BASE, "not queued behind dropped requests: {:?}", start.elapsed());
    }

    /// A client that disconnects mid-hash frees its Argon2 slot, tarpit turn and bucket only when
    /// the hash is done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_slot_is_held_until_the_hash_ends_even_if_the_request_is_dropped() {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let gate = LoginGate::with_verifier(test_verifier(Some((started_tx, release_rx))));
        let task = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.attempt("192.168.5.5".into(), PeerKind::Remote, "phc".into(), "wrong".into()).await })
        };
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap()).await.unwrap();
        task.abort();
        let _ = task.await;
        assert_eq!(gate.0.remote.available_permits(), REMOTE_VERIFY_SLOTS - 1, "slot still held");
        assert_eq!(gate.begin("192.168.5.5".into(), PeerKind::Remote).err(), Some(GateRefusal::InFlight), "bucket still busy");
        release_tx.send(()).unwrap();
        for _ in 0..500 {
            if gate.0.remote.available_permits() == REMOTE_VERIFY_SLOTS {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(gate.0.remote.available_permits(), REMOTE_VERIFY_SLOTS, "released when the hash ended");
        assert_eq!(gate.0.state.lock().unwrap().buckets["192.168.5.5"].failures.len(), 1, "recorded from inside the task");
        assert!(gate.begin("192.168.5.5".into(), PeerKind::Remote).is_ok());
    }

    /// Spawns `n` attempts and lets them all reach their first wait.
    async fn spawn_attempts(gate: &LoginGate, n: usize, kind: PeerKind) -> Vec<tokio::task::JoinHandle<Result<bool, GateRefusal>>> {
        let tasks = (0..n)
            .map(|i| {
                let gate = gate.clone();
                tokio::spawn(async move { gate.attempt(format!("192.168.7.{i}"), kind, "phc".into(), "wrong".into()).await })
            })
            .collect();
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        tasks
    }

    /// Review finding 1: attempts already queued for a slot when the budget ran out must not
    /// hash at full speed.
    #[tokio::test(start_paused = true)]
    async fn attempts_queued_when_the_budget_runs_out_are_tarpitted_too() {
        let times = Arc::new(Mutex::new(Vec::new()));
        let gate = {
            let times = times.clone();
            LoginGate::with_verifier(Arc::new(move |_: &str, _: &str| {
                lock(&times).push(tokio::time::Instant::now());
                false
            }))
        };
        for i in 0..GLOBAL_FAILURES - 1 {
            gate.begin(format!("10.1.{}.1", i / PEER_FAILURES), PeerKind::Remote).unwrap().finish(false);
        }
        let held: Vec<_> = (0..REMOTE_VERIFY_SLOTS).map(|_| gate.0.remote.clone().try_acquire_owned().unwrap()).collect();
        let start = tokio::time::Instant::now();
        let tasks = spawn_attempts(&gate, 12, PeerKind::Shared).await;
        drop(held);
        for t in tasks {
            let r = t.await.unwrap();
            assert!(matches!(r, Ok(false) | Err(GateRefusal::Busy)), "{r:?}");
        }
        let at_once = lock(&times).iter().filter(|t| t.duration_since(start) < TARPIT_BASE).count();
        assert!(at_once <= REMOTE_VERIFY_SLOTS, "{at_once} guesses hashed before the first tarpit turn");
    }

    /// Review findings 1 and 3: shared-bucket attempts and the tarpit queue are bounded; the
    /// rest are told to come back (429), not queued.
    #[tokio::test(start_paused = true)]
    async fn shared_waiters_and_the_tarpit_queue_are_bounded() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        let held: Vec<_> = (0..REMOTE_VERIFY_SLOTS).map(|_| gate.0.remote.clone().try_acquire_owned().unwrap()).collect();
        let tasks = spawn_attempts(&gate, MAX_SHARED_WAITERS + 4, PeerKind::Shared).await;
        let mut busy = 0;
        for t in &tasks {
            if t.is_finished() {
                busy += 1;
            }
        }
        assert_eq!(busy, 4, "past {MAX_SHARED_WAITERS} shared attempts");
        drop(held);
        for t in tasks {
            let _ = t.await;
        }
        let gate = LoginGate::with_verifier(test_verifier(None));
        spend_global_budget(&gate);
        let tasks = spawn_attempts(&gate, TARPIT_QUEUE + 3, PeerKind::Remote).await;
        let mut busy = 0;
        for t in tasks {
            if t.await.unwrap() == Err(GateRefusal::Busy) {
                busy += 1;
            }
        }
        assert_eq!(busy, 3, "past {TARPIT_QUEUE} queued for the tarpit");
    }

    /// Rotating link-local / unique-local addresses inside one /64 does not dodge the backoff:
    /// the /64 has its own (larger) limit, and an attempt has to pass both.
    #[tokio::test(start_paused = true)]
    async fn rotating_addresses_inside_one_ula_64_still_backs_off() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        for i in 0..NET_FAILURES {
            gate.begin(format!("fd00:1:2:3::{:x}", i + 1), PeerKind::Remote).unwrap().finish(false);
        }
        assert!(gate.begin("fd00:1:2:3::ffff".into(), PeerKind::Remote).unwrap().backoff.is_some(), "a new address in the same /64 waits");
        assert!(gate.begin("fd00:1:2:4::1".into(), PeerKind::Remote).unwrap().backoff.is_none(), "another /64 does not");
        // Neighbours in the /64 still have their own buckets: one address' failures alone don't
        // reach the /64 limit.
        for _ in 0..PEER_FAILURES {
            gate.begin("fd00:9:9:9::1".into(), PeerKind::Remote).unwrap().finish(false);
        }
        assert!(gate.begin("fd00:9:9:9::2".into(), PeerKind::Remote).unwrap().backoff.is_none());
    }

    /// One tarpit place per bucket and per /64, and the last place kept for a fresh peer.
    #[tokio::test(start_paused = true)]
    async fn the_tarpit_queue_has_one_place_per_bucket_and_one_kept_for_a_fresh_peer() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        spend_global_budget(&gate);
        let first = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.attempt("fd00:1:2:3::1".into(), PeerKind::Remote, "phc".into(), "wrong".into()).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        assert_eq!(gate.attempt("fd00:1:2:3::2".into(), PeerKind::Remote, "phc".into(), "wrong".into()).await, Err(GateRefusal::Busy), "the /64 already has its place");
        // Non-fresh peers (a failure each already) take every place but the last.
        let mut tasks = vec![first];
        for i in 0..TARPIT_QUEUE {
            let key = format!("192.168.8.{i}");
            gate.begin(key.clone(), PeerKind::Remote).unwrap().finish(false);
            let gate = gate.clone();
            tasks.push(tokio::spawn(async move { gate.attempt(key, PeerKind::Remote, "phc".into(), "wrong".into()).await }));
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        let busy = tasks.iter().filter(|t| t.is_finished()).count();
        assert_eq!(busy, 2, "{} non-fresh places", TARPIT_QUEUE - 1);
        // A fresh device still gets the kept place.
        let owner = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.attempt("192.168.1.20".into(), PeerKind::Remote, "phc".into(), PW.into()).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        assert!(!owner.is_finished(), "queued, not turned away");
        assert_eq!(lock(&gate.0.state).tarpit_waiting, TARPIT_QUEUE);
        assert_eq!(owner.await.unwrap(), Ok(true));
        for t in tasks {
            let _ = t.await;
        }
    }

    /// Making room for a ULA attempt's /64 key must not evict its own, just-made address key.
    #[tokio::test(start_paused = true)]
    async fn a_ula_attempt_needing_two_keys_in_a_nearly_full_table_does_not_panic() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        for i in 0..(MAX_BUCKETS - 1) as u32 {
            gate.begin(std::net::Ipv4Addr::from(0x0A00_0000 + i).to_string(), PeerKind::Remote).unwrap().finish(false);
        }
        let r = gate.begin("fd00:7:7:7::1".into(), PeerKind::Remote);
        assert!(matches!(r, Ok(_) | Err(GateRefusal::Busy)));
        drop(r);
        assert!(lock(&gate.0.state).buckets.len() <= MAX_BUCKETS);
    }

    /// The last entries are kept for a fresh device: with the rest held by peers backing off, a
    /// peer whose /64 is failing is told busy, a fresh one still gets in.
    #[tokio::test(start_paused = true)]
    async fn the_last_table_entries_are_kept_for_fresh_devices() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        for _ in 0..NET_FAILURES {
            gate.begin("fd00:6:6:6::1".into(), PeerKind::Remote).unwrap().finish(false);
        }
        for i in 0..(MAX_BUCKETS - FRESH_BUCKETS - 2) as u32 {
            let key = std::net::Ipv4Addr::from(0x0A00_0000 + i).to_string();
            for _ in 0..PEER_FAILURES {
                gate.begin(key.clone(), PeerKind::Remote).unwrap().finish(false);
            }
        }
        assert_eq!(lock(&gate.0.state).buckets.len(), MAX_BUCKETS - FRESH_BUCKETS);
        assert_eq!(gate.begin("fd00:6:6:6::2".into(), PeerKind::Remote).err(), Some(GateRefusal::Busy), "its /64 is failing");
        assert!(gate.begin("192.168.1.20".into(), PeerKind::Remote).is_ok(), "a fresh device gets a kept entry");
    }

    /// A full bucket table never forgets a bucket that is backing off (or in use): new peers are
    /// told "busy" instead, so 4096 fresh addresses cannot reset anyone's backoff.
    #[tokio::test(start_paused = true)]
    async fn a_full_bucket_table_keeps_buckets_that_are_backing_off() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        for _ in 0..NET_FAILURES {
            gate.begin("fd00:5:5:5::1".into(), PeerKind::Remote).unwrap().finish(false);
        }
        for i in 0..(MAX_BUCKETS - 2) as u32 {
            let key = std::net::Ipv4Addr::from(0x0A00_0000 + i).to_string();
            for _ in 0..PEER_FAILURES {
                gate.begin(key.clone(), PeerKind::Remote).unwrap().finish(false);
            }
        }
        assert_eq!(lock(&gate.0.state).buckets.len(), MAX_BUCKETS);
        assert_eq!(gate.begin("192.168.1.20".into(), PeerKind::Remote).err(), Some(GateRefusal::Busy));
        let st = lock(&gate.0.state);
        assert!(st.buckets["10.0.0.0"].blocked(tokio::time::Instant::now()), "still backing off");
        assert!(st.buckets["net:fd00:5:5:5::/64"].blocked(tokio::time::Instant::now()), "the /64 too");
    }

    /// Review finding 2: connect/reset loops cannot grow the gate's memory.
    #[tokio::test]
    async fn the_gate_remembers_a_bounded_number_of_failures_and_buckets() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        for _ in 0..20_000 {
            drop(gate.begin("192.168.1.9".into(), PeerKind::Remote).unwrap());
        }
        {
            let st = lock(&gate.0.state);
            assert_eq!(st.buckets["192.168.1.9"].failures.len(), PEER_FAILURES + FAILURE_SLACK);
            assert_eq!(st.global_failures.len(), GLOBAL_FAILURES * FAILURE_SLACK);
        }
        for i in 0..(MAX_BUCKETS + 500) as u32 {
            drop(gate.begin(std::net::Ipv4Addr::from(0x0A00_0000 + i).to_string(), PeerKind::Remote).unwrap());
        }
        assert!(lock(&gate.0.state).buckets.len() <= MAX_BUCKETS);
    }

    /// Review finding 5: a panic while the gate's lock is held does not take sign-in down.
    #[tokio::test]
    async fn a_poisoned_gate_lock_still_works() {
        let gate = LoginGate::with_verifier(test_verifier(None));
        let g = gate.clone();
        let _ = std::thread::spawn(move || {
            let _held = g.0.state.lock();
            panic!("poison it");
        })
        .join();
        assert!(gate.0.state.is_poisoned());
        assert_eq!(gate.attempt("192.168.1.9".into(), PeerKind::Remote, "phc".into(), PW.into()).await, Ok(true));
    }

    #[test]
    fn write_private_tightens_an_existing_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PASSWORD_FILE);
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&path, "new").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn the_gateway_is_this_machine_only_with_local_access() {
        // "This machine", seen from inside a container, is the default gateway and nothing else.
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        assert_eq!(bridge_gateway_from_route_table(table), Some("172.17.0.1".parse().unwrap()));
        assert_eq!(bridge_gateway_from_route_table("Iface\tDestination\tGateway\n"), None);
        let route = |gw: &str, net: &str, mask: &str| {
            format!("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t{gw}\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t{net}\t00000000\t0001\t0\t0\t0\t{mask}\t0\t0\t0\n")
        };
        assert_eq!(bridge_gateway_from_route_table(&route("0110A8C0", "0010A8C0", "00F0FFFF")), Some("192.168.16.1".parse().unwrap()), "a Docker 192.168.16.0/20 network");
        assert_eq!(bridge_gateway_from_route_table(&route("0101A8C0", "0001A8C0", "00FFFFFF")), None, "br0: the LAN router on a home /24");
        assert_eq!(bridge_gateway_from_route_table(&route("0100000A", "0000000A", "000000FF")), None, "10.0.0.0/8 is not a Docker default pool");
        let named = crate::client_key::parse_trusted_proxies("10.9.0.0/24");
        let gw = Some("172.17.0.1".parse().unwrap());
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        for access in [Access::Local, Access::Lan] {
            assert!(local_peer(access, ip("127.0.0.1"), &[], gw) && local_peer(access, ip("::1"), &[], gw));
            assert!(!local_peer(access, ip("192.168.1.50"), &[], gw));
            assert!(local_peer(access, ip("10.9.0.7"), &named, gw) && !local_peer(access, ip("10.9.1.7"), &named, gw));
            assert!(!local_peer(access, ip("172.17.0.1"), &[], None), "not in a container: the gateway is the LAN's router");
        }
        assert!(local_peer(Access::Local, ip("172.17.0.1"), &[], gw), "local: the port is on 127.0.0.1, so the gateway carries on-box traffic only");
        assert!(!local_peer(Access::Lan, ip("172.17.0.1"), &[], gw), "lan: docker-proxy can make any LAN client look like the gateway");
    }

    #[tokio::test]
    async fn start_shows_an_owner_invite_then_the_standing_link_needs_a_space_and_stop_refuses_the_api() {
        let (app, ctl, token, _launch, _dir) = admin(true).await;
        let session = login(&app, &token).await;
        let authed = |method: &'static str, path: &'static str| Call { cookie: Some(&session), ..Call::new(method, path) };
        let api = crate::api::router(ctl.state.clone());

        assert_eq!(call(&app, authed("POST", "/admin/api/start")).await.0, StatusCode::OK);
        let (_, _, st) = call(&app, authed("GET", "/admin/api/status")).await;
        assert_eq!(st["phase"], "running");
        assert_eq!(st["owner_claimed"], false);
        assert_eq!(st["members"], 0);
        // p2p is off in this test, so there is no node id to build a link from; the setup code
        // itself is what gates signup.
        let code = ctl.status().setup_code.expect("start created the owner code");
        let signup = |name: &'static str, code: Option<String>| {
            let api = api.clone();
            async move { crate::tests::send(&api, "POST", "/api/auth/signup", None, Some(json!({ "username": name, "password": "password123", "join_code": code }))).await }
        };
        assert_eq!(signup("stranger", None).await.0, StatusCode::FORBIDDEN, "a started server is never open");
        // "New invite" before anyone owns it replaces the code: the old one dies.
        assert_eq!(call(&app, authed("POST", "/admin/api/invite")).await.0, StatusCode::OK);
        let fresh = ctl.status().setup_code.unwrap();
        assert_ne!(code, fresh);
        assert_eq!(signup("owner", Some(code)).await.0, StatusCode::FORBIDDEN);
        let (status, owner) = signup("owner", Some(fresh)).await;
        assert_eq!(status, StatusCode::OK);
        let (_, _, st) = call(&app, authed("GET", "/admin/api/status")).await;
        assert_eq!((st["owner_claimed"].as_bool(), st["members"].as_i64()), (Some(true), Some(1)));

        // The standing invite link: needs a space; then it is the owner's approval-required,
        // never-expiring code — the same one the app shows (one per server).
        assert_eq!(call(&app, authed("POST", "/admin/api/invite")).await.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(call(&app, authed("POST", "/admin/api/invite/off")).await.0, StatusCode::INTERNAL_SERVER_ERROR);
        let owner_token = owner["token"].as_str().unwrap();
        let (status, made) = crate::tests::send(&api, "POST", "/api/servers", Some(owner_token), Some(json!({ "name_ciphertext": "AAAA" }))).await;
        assert_eq!(status, StatusCode::OK);
        let server_id = made["server_id"].as_str().or(made["id"].as_str()).expect("server id").to_string();
        let standing = || async { ctl.standing_invite().await.unwrap() };
        let invite = standing().await.expect("made on first ask");
        let (kind, approval, inviter, expires, max_uses): (String, i64, String, Option<i64>, Option<i64>) =
            sqlx::query_as("SELECT kind, requires_approval, inviter_id, expires_at, max_uses FROM invites WHERE code = $1").bind(&invite).fetch_one(&ctl.state.db).await.unwrap();
        assert_eq!((kind.as_str(), approval, inviter.as_str(), expires, max_uses), ("code", 1, owner["user_id"].as_str().unwrap(), None, None));
        let (_, app_view) = crate::tests::send(&api, "GET", &format!("/api/servers/{server_id}/standing-invite"), Some(owner_token), None).await;
        assert_eq!(app_view["code"], invite.as_str(), "the page and the app show the same link");
        // Reset: a new code, the old one is dead.
        assert_eq!(call(&app, authed("POST", "/admin/api/invite")).await.0, StatusCode::OK);
        let fresh = standing().await.unwrap();
        assert_ne!(fresh, invite);
        assert_eq!(signup("late", Some(invite)).await.0, StatusCode::FORBIDDEN);
        // Turn off: no link at all, and none made on the next status poll; the page says so.
        assert_eq!(call(&app, authed("POST", "/admin/api/invite/off")).await.0, StatusCode::OK);
        assert_eq!(standing().await, None);
        let (_, _, st) = call(&app, authed("GET", "/admin/api/status")).await;
        assert!(st["invite"].is_null() || st["invite"]["kind"] == "off", "{st}");
        assert_eq!(signup("after", Some(fresh)).await.0, StatusCode::FORBIDDEN);
        // Turn on (the same button as Reset): a new code.
        assert_eq!(call(&app, authed("POST", "/admin/api/invite")).await.0, StatusCode::OK);
        assert!(standing().await.is_some());

        // Stop: the API refuses everyone (health stays up), and the choice is remembered.
        assert_eq!(call(&app, authed("POST", "/admin/api/stop")).await.0, StatusCode::OK);
        assert_eq!(crate::tests::send(&api, "GET", "/api/auth/me", Some(owner_token), None).await.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(crate::tests::send(&api, "GET", "/health", None, None).await.0, StatusCode::OK);
        assert!(!ctl.should_autostart().await);
        assert_eq!(call(&app, authed("POST", "/admin/api/restart")).await.0, StatusCode::OK);
        assert_eq!(crate::tests::send(&api, "GET", "/api/auth/me", Some(owner_token), None).await.0, StatusCode::OK);
        assert!(ctl.should_autostart().await);
    }

    #[test]
    fn weak_admin_passwords_are_refused_without_echoing_them() {
        for weak in ["short", "elevenchars", "aaaaaaaaaaaaaaaa", "abababababababab", "123456789012", "Password1234!", "UNRAID-2026-admin", "qwertyuiop12"] {
            assert!(password_problem(weak).is_some(), "{weak}");
        }
        for good in [PW, "tangerine-otter-42", "Ünraid ist schön 9"] {
            assert_eq!(password_problem(good), None, "{good}");
        }
        assert!(password_problem(&"x1y2z3".repeat(200)).is_some(), "too long");
    }

    #[test]
    fn the_admin_password_is_stored_hashed_rotated_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(PASSWORD_FILE);
        assert_eq!(settle_password(dir.path(), None), None);
        assert!(!file.exists());
        let first = settle_password(dir.path(), Some(PW.into())).unwrap();
        let stored = std::fs::read_to_string(&file).unwrap();
        assert!(stored.starts_with("$argon2id$") && !stored.contains(PW));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Unchanged: the same hash (no rewrite at every start).
        assert_eq!(settle_password(dir.path(), Some(PW.into())).unwrap(), first);
        // Changed: rotated; the old one no longer verifies.
        let second = settle_password(dir.path(), Some("tangerine-otter-42".into())).unwrap();
        assert_ne!(second, first);
        assert!(!crate::auth::verify_secret(PW, &second));
        // Too weak: refused, and the old hash is gone too.
        assert_eq!(settle_password(dir.path(), Some("password1234".into())), None);
        assert!(!file.exists());
        settle_password(dir.path(), Some(PW.into())).unwrap();
        // Cleared: removed.
        assert_eq!(settle_password(dir.path(), Some(String::new())), None);
        assert!(!file.exists());
    }

    #[test]
    fn lan_access_needs_a_password_and_anything_unknown_is_local() {
        assert_eq!(resolve_access(None, false), Access::Local);
        assert_eq!(resolve_access(Some("LAN"), true), Access::Lan);
        assert_eq!(resolve_access(Some("lan"), false), Access::Local);
        assert_eq!(resolve_access(Some("everyone"), true), Access::Local);
        assert_eq!(resolve_access(Some(" local "), true), Access::Local);
    }
}
