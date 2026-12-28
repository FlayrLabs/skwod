//! Shared application state.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::limiter::{OnceSet, RateLimiter};
use crate::rt::RealtimeHub;

/// One pool type for either backend. Queries use `$N` placeholders + dialect-neutral SQL, so the
/// same code runs on SQLite (default, single-binary self-host) or Postgres (`--database-url`).
pub type Db = sqlx::Pool<sqlx::Any>;

/// Is `db` a SQLite database (else Postgres)?
pub fn is_sqlite(db: &Db) -> bool {
    db.connect_options().database_url.scheme().starts_with("sqlite")
}

/// Begin a transaction that WRITES ([`begin_snapshot`] is for one that only reads).
///
/// On SQLite (WAL) it takes the write lock at once (`BEGIN IMMEDIATE`). A plain `BEGIN` is
/// deferred: a transaction that reads first gets a snapshot, and when it then writes after
/// another connection committed, SQLite refuses it with `SQLITE_BUSY_SNAPSHOT` (code 517,
/// "database is locked") straight away — the busy timeout does not apply, the snapshot cannot
/// be upgraded. Taken up front, the lock is waited for (busy timeout) instead. On Postgres a
/// plain `BEGIN`: row locks do this job there.
pub async fn begin_write(db: &Db) -> Result<sqlx::Transaction<'static, sqlx::Any>, sqlx::Error> {
    begin_apart(db, is_sqlite(db).then_some("BEGIN IMMEDIATE")).await
}

/// Begin a transaction that only READS, all of it from the database as it was at its first
/// statement: for something that is read in steps, where a change in between would tear it. (On
/// SQLite a plain `BEGIN` is that; it never waits for a writer, nor a writer for it.)
pub async fn begin_snapshot(db: &Db) -> Result<sqlx::Transaction<'static, sqlx::Any>, sqlx::Error> {
    begin_apart(db, (!is_sqlite(db)).then_some("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")).await
}

/// Begin with `statement` (none: a plain `BEGIN`) in a task of its own, which finishes also when
/// the caller is dropped, as a request is whose client went away. sqlx (0.8.6) knows of a
/// transaction only once `BEGIN` has been answered: dropped before that, the connection went back
/// to the pool inside one, where others then read old data and could write nothing. Finished here,
/// it is dropped as any transaction nobody commits, and rolled back.
async fn begin_apart(db: &Db, statement: Option<&'static str>) -> Result<sqlx::Transaction<'static, sqlx::Any>, sqlx::Error> {
    let db = db.clone();
    let begun = tokio::spawn(async move {
        match statement {
            Some(statement) => db.begin_with(statement).await,
            None => db.begin().await,
        }
    });
    begun.await.unwrap_or_else(|e| Err(sqlx::Error::Protocol(format!("the transaction did not begin: {e}"))))
}

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub rt: RealtimeHub,
    pub limiter: RateLimiter,
    /// Proof-of-work stamps already spent (single use; see `client_key.rs`).
    pub used_stamps: OnceSet,
    /// Directory for encrypted blob storage (<data>/blobs).
    pub blob_dir: PathBuf,
    /// Directory for published app releases (<data>/releases): a `manifest.json` + the `.zip`/`.apk`
    /// artifacts served to clients by the self-update endpoints. Derived from `blob_dir`'s parent.
    pub releases_dir: PathBuf,
    /// Live WebSocket connections per user — presence is DERIVED from these: when a user's last
    /// socket closes they flip offline automatically (no goodbye frame needed).
    /// An async mutex, held ACROSS the offline DB write + broadcast, so a quick reconnect can never
    /// interleave its registration with a stale offline transition (write-after-online race).
    pub ws_conns: Arc<Mutex<HashMap<String, u32>>>,
    /// APNs sender for silent push wakeups, when configured via APNS_* env (else None = disabled).
    pub apns: Option<Arc<crate::apns::Apns>>,
    /// FCM sender for Android push wakeups, when configured via FCM_* env (else None = disabled).
    pub fcm: Option<Arc<crate::fcm::Fcm>>,
    /// Reverse proxies whose `X-Forwarded-For` is believed (`SKWOD_TRUSTED_PROXIES`, comma-separated
    /// IPs/CIDRs). Nothing is trusted by default — not even loopback. See `client_key.rs`.
    pub trusted_proxies: Arc<Vec<crate::client_key::IpNet>>,
    /// Sessions (by token hash) with a live WebSocket right now. The push gateway path never wakes
    /// a device that is connected (`gateway.rs`). In memory only.
    pub ws_sessions: Arc<std::sync::Mutex<HashMap<Vec<u8>, u32>>>,
    /// session hash → topic → how many of its REACHABLE sockets are subscribed to it. A push
    /// wake is skipped only for an event on a topic found here: an open socket that was never
    /// going to be handed the event does not stand in for the wake (`gateway.rs`, rule 3).
    pub ws_topics: Arc<std::sync::Mutex<SessionTopics>>,
    /// Coalescing/jittering scheduler for blind push-gateway wakes.
    pub waker: crate::gateway::Waker,
    /// `false` while the host has pressed Stop on the admin page: the API answers 503 (except
    /// `/health`). Always `true` unless `skwod run --wait-for-start` manages it (`control.rs`).
    pub serving: Arc<std::sync::atomic::AtomicBool>,
    /// The LAN-discovery key while the host is announcing on its local network (else `None`).
    pub lan_key: Arc<std::sync::Mutex<Option<skwod_net::lan::LanKey>>>,
    /// The p2p endpoint's public facts (node id, fallback policy), set once `skwod run` starts it.
    pub p2p: Arc<std::sync::OnceLock<crate::p2p::P2pStatus>>,
    /// The live p2p endpoint (replaced if p2p is restarted in-process), for its home relay.
    pub p2p_endpoint: Arc<std::sync::Mutex<Option<skwod_net::Endpoint>>>,
    /// Calls that are ringing right now (one per voice channel, ~45 s), so a device that
    /// connects late — woken by a push — still learns which room to join (`voice.rs`).
    pub rings: crate::voice::Rings,
    /// Direct-message calls that are ringing right now (memory only; `dm_calls.rs`).
    pub dm_rings: crate::dm_calls::DmRings,
    /// Who is in which voice room right now (in memory; `voice_state.rs`).
    pub voice_states: crate::voice_state::VoiceStates,
    /// Whether the bundled call server runs, and why not (`livekit.rs`).
    pub voice: crate::livekit::VoiceHealth,
    /// Serializes "a member opens a server's first voice room" so two members arriving at once
    /// get the same room instead of two (`structure.rs`).
    pub voice_room_lock: Arc<Mutex<()>>,
    /// The public address(es) this instance is served at (`SKWOD_PUBLIC_URL`, comma-separated).
    /// Origin-bound instance proofs and the signed address record use them (`structure.rs`).
    pub public_urls: Arc<Vec<String>>,
    /// Most bytes of blobs one account may hold at once (`SKWOD_BLOB_QUOTA_MB`, default 5 GiB).
    pub blob_quota_bytes: i64,
    /// New uploads are refused while the data volume has less free space than this
    /// (`SKWOD_BLOB_FREE_FLOOR_MB`, default 1 GiB), so attachments cannot fill the host's disk.
    pub blob_free_floor_bytes: u64,
    /// Most bytes of message, DM, reaction and attachment-metadata ciphertext one account may
    /// have stored (`SKWOD_MESSAGE_QUOTA_MB`, default 512 MiB; 0 = unlimited). See `storage.rs`.
    pub message_quota_bytes: i64,
    /// The chunk uploads whose bodies are being read right now (`blobs.rs`).
    pub uploads: crate::blobs::Uploads,
    /// Per-account stored-bytes counters behind that quota.
    pub usage: crate::storage::Usage,
    /// Refuse a session that is bound to no device once its account has one. On from build 45
    /// (every build-45 client binds before its first request); `SKWOD_REQUIRE_BOUND_SESSIONS=0`
    /// is the operator's way out while members are still on older builds. See
    /// `auth::install_standing`.
    pub require_bound_sessions: bool,
    /// Require a signed device proof for destructive actions, not just a session of a current
    /// install. On from build 45; `SKWOD_REQUIRE_DEVICE_PROOFS=0` turns it off. See
    /// `keydir::destructive_authority`.
    pub require_device_proofs: bool,
    /// "Add a device" by QR without a password (build 48, `pairing.rs`). OFF unless the operator
    /// sets `SKWOD_QR_PAIRING=1`, until the client flow has shipped and been reviewed.
    pub qr_pairing: bool,
    /// `SKWOD_PQ_REQUIRED=1`: registrations, prekey uploads and link approvals must carry the
    /// hybrid post-quantum fields (`pq_identity.rs`); requests without them get 426. Off by default.
    pub pq_required: bool,
    /// `SKWOD_PQ_SEAL_REQUIRED=1`: an unwrapped sealed envelope for a device that published a
    /// post-quantum mailbox key is refused with 426 (`mailbox_key.rs`). Off by default: during the
    /// additive rollout wrapped and unwrapped deposits are both accepted.
    pub pq_seal_required: bool,
    /// How many accounts created with one invite may be unadmitted at once
    /// (`SKWOD_INVITE_PENDING_SIGNUPS`, default 10). See `join.rs`.
    pub invite_pending_signups: i64,
    /// `SKWOD_OPEN_SIGNUP`: accounts may be created without an invite, but only once the
    /// server has its owner. Until then the owner setup code is the only way in, whatever this
    /// says (`join::signup_requires_code`). Read once at startup. Off by default.
    pub open_signup: bool,
    /// `SKWOD_DEV_NO_OWNER=1`, **debug builds only** (a release build cannot turn it on): `run`
    /// does not give a fresh volume its owner setup code, so the instance has no owner and no
    /// gate at all. The live tests of `core/` start such a server; nothing else should.
    pub dev_no_owner: bool,
    /// How large ONE file may be, in bytes (`limits.rs`): `SKWOD_MAX_UPLOAD_MB`, default 100 MB,
    /// replaced by what the instance owner set from the app. Shared, so a change by the owner
    /// applies to every request at once.
    pub max_upload_bytes: Arc<std::sync::atomic::AtomicU64>,
    /// Story-music previews fetched for members (`music.rs`): a small, short-lived cache.
    pub music: crate::music::Previews,
    /// What `SKWOD_MAX_UPLOAD_MB` said (bounded), to go back to when the owner clears their value.
    pub max_upload_env_bytes: u64,
    /// A session lives this long after its last use (`SKWOD_SESSION_TTL_SECS`, default 30 days)…
    pub session_ttl_ms: i64,
    /// …but never longer than this after sign-in (`SKWOD_SESSION_MAX_SECS`, default 1 year).
    pub session_max_ms: i64,
    /// How often an open WebSocket is pinged (`SKWOD_WS_PING_SECS`, default 20). A socket that
    /// has said nothing for two intervals + 10 s is closed (`ws.rs`).
    pub ws_ping: std::time::Duration,
    /// How long a socket has to prove it read a message, sealed-mail or ring event before the
    /// device is push-woken anyway (`SKWOD_WS_ACK_MS`, default 3000; `ws.rs` "delivery acks").
    pub ws_ack: std::time::Duration,
    /// The ack deadline is `ws_ack` ± a random share of this (750 ms), so a wake for a socket
    /// that did not answer never fires at a fixed offset from the event.
    pub ws_ack_jitter: std::time::Duration,
    /// p2p node ids that recently showed a valid session (`p2p.rs`).
    pub p2p_authenticated: crate::p2p::AuthenticatedNodes,
    /// Devices seen behaving like a build that can no longer take part (`oldbuilds.rs`).
    pub old_devices: crate::oldbuilds::OldDevices,
    /// The post-quantum instance key, once loaded (`pq_instance.rs`).
    pub pq_instance: Arc<tokio::sync::OnceCell<Arc<crate::pq_instance::PqInstance>>>,
    /// When the use of some session could last not be written (unix ms; `auth::touch_session_device`).
    pub touch_failed_at: Arc<std::sync::atomic::AtomicI64>,
    /// Mailbox reads that may do their housekeeping now (`keydir::sealed_inbox`).
    pub inbox_housekeeping: Arc<tokio::sync::Semaphore>,
    /// Tests only (build 53): the temporary directory behind `blob_dir` (and a test's database
    /// file), removed when the last clone of this state is dropped — a panicking test too.
    #[cfg(test)]
    pub test_dir: Option<Arc<tempfile::TempDir>>,
    /// Tests only: statements that run once, on another connection, between the two steps of
    /// reading a page of messages: what somebody else does at that moment.
    #[cfg(test)]
    pub mid_page: Arc<std::sync::Mutex<Vec<String>>>,
    /// Tests only: when set, the write lock is taken once a device proof was checked and before
    /// it is recorded (`keydir::device_proof_signer`), and handed to the test, which holds it.
    #[cfg(test)]
    pub lock_before_proof: LockHandOver,
}

#[cfg(test)]
pub type LockHandOver = Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<sqlx::Transaction<'static, sqlx::Any>>>>>;

/// The free space the server leaves on the data volume (`SKWOD_BLOB_FREE_FLOOR_MB`, 1 GiB).
pub fn free_floor_bytes() -> u64 {
    env_num::<u64>("SKWOD_BLOB_FREE_FLOOR_MB").unwrap_or(1024).saturating_mul(1024 * 1024)
}

fn env_num<T: std::str::FromStr>(name: &str) -> Option<T> {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok())
}

impl AppState {
    pub fn new(db: Db, blob_dir: PathBuf) -> Self {
        // Releases sit next to blobs under the data dir (<data>/releases), so every existing
        // `AppState::new(pool, data.join("blobs"))` call site keeps working with no signature change.
        let releases_dir = blob_dir
            .parent()
            .map(|p| p.join("releases"))
            .unwrap_or_else(|| PathBuf::from("releases"));
        let max_upload_env_bytes = crate::limits::from_env_value(std::env::var("SKWOD_MAX_UPLOAD_MB").ok().as_deref());
        Self {
            max_upload_bytes: Arc::new(std::sync::atomic::AtomicU64::new(max_upload_env_bytes)),
            max_upload_env_bytes,
            music: Default::default(),
            db,
            rt: RealtimeHub::new(),
            limiter: RateLimiter::new(),
            used_stamps: OnceSet::default(),
            blob_dir,
            releases_dir,
            ws_conns: Arc::new(Mutex::new(HashMap::new())),
            apns: crate::apns::Apns::from_env().map(Arc::new),
            fcm: crate::fcm::Fcm::from_env().map(Arc::new),
            trusted_proxies: Arc::new(
                std::env::var("SKWOD_TRUSTED_PROXIES")
                    .map(|v| crate::client_key::parse_trusted_proxies(&v))
                    .unwrap_or_default(),
            ),
            ws_sessions: Arc::default(),
            ws_topics: Arc::default(),
            waker: crate::gateway::Waker::from_env(),
            serving: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            lan_key: Arc::default(),
            p2p: Arc::default(),
            p2p_endpoint: Arc::default(),
            rings: crate::voice::Rings::default(),
            dm_rings: crate::dm_calls::DmRings::default(),
            voice_states: crate::voice_state::VoiceStates::default(),
            voice: Default::default(),
            voice_room_lock: Arc::default(),
            public_urls: Arc::new(
                std::env::var("SKWOD_PUBLIC_URL").map(|v| v.split(',').map(|s| s.trim().to_string()).collect()).unwrap_or_default(),
            ),
            blob_quota_bytes: env_num::<i64>("SKWOD_BLOB_QUOTA_MB").unwrap_or(5 * 1024).max(1) * 1024 * 1024,
            blob_free_floor_bytes: free_floor_bytes(),
            message_quota_bytes: env_num::<i64>("SKWOD_MESSAGE_QUOTA_MB").unwrap_or(512).max(0).saturating_mul(1024 * 1024),
            uploads: Default::default(),
            usage: Default::default(),
            require_device_proofs: env_on_by_default("SKWOD_REQUIRE_DEVICE_PROOFS"),
            qr_pairing: env_off_by_default("SKWOD_QR_PAIRING"),
            pq_required: env_off_by_default("SKWOD_PQ_REQUIRED"),
            pq_seal_required: env_off_by_default("SKWOD_PQ_SEAL_REQUIRED"),
            require_bound_sessions: env_on_by_default("SKWOD_REQUIRE_BOUND_SESSIONS"),
            open_signup: env_off_by_default("SKWOD_OPEN_SIGNUP"),
            dev_no_owner: cfg!(debug_assertions) && std::env::var("SKWOD_DEV_NO_OWNER").is_ok_and(|v| v == "1"),
            invite_pending_signups: env_num::<i64>("SKWOD_INVITE_PENDING_SIGNUPS").unwrap_or(crate::join::DEFAULT_INVITE_PENDING_SIGNUPS).max(1),
            session_ttl_ms: env_num::<i64>("SKWOD_SESSION_TTL_SECS").unwrap_or(30 * 24 * 60 * 60).max(60) * 1000,
            session_max_ms: env_num::<i64>("SKWOD_SESSION_MAX_SECS").unwrap_or(365 * 24 * 60 * 60).max(60) * 1000,
            p2p_authenticated: Default::default(),
            touch_failed_at: Arc::default(),
            inbox_housekeeping: Arc::new(tokio::sync::Semaphore::new(crate::keydir::HOUSEKEEPING_PLACES)),
            #[cfg(test)]
            test_dir: None,
            #[cfg(test)]
            mid_page: Arc::default(),
            #[cfg(test)]
            lock_before_proof: Arc::default(),
            old_devices: Default::default(),
            pq_instance: Arc::default(),
            ws_ping: std::time::Duration::from_secs(env_num::<u64>("SKWOD_WS_PING_SECS").unwrap_or(20).clamp(1, 120)),
            ws_ack: std::time::Duration::from_millis(env_num::<u64>("SKWOD_WS_ACK_MS").unwrap_or(3000).clamp(1000, 30_000)),
            ws_ack_jitter: std::time::Duration::from_millis(750),
        }
    }

    pub fn session_online(&self, session_hash: &[u8]) {
        *self.ws_sessions.lock().expect("ws sessions lock").entry(session_hash.to_vec()).or_insert(0) += 1;
    }

    pub fn session_offline(&self, session_hash: &[u8]) {
        let mut map = self.ws_sessions.lock().expect("ws sessions lock");
        match map.get_mut(session_hash) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                map.remove(session_hash);
            }
        }
    }

    /// Does any socket of this session count as reachable? What decides a wake is
    /// [`Self::session_handed`]; this is how the tests observe a socket's reachability.
    #[cfg(test)]
    pub fn session_connected(&self, session_hash: &[u8]) -> bool {
        self.ws_sessions.lock().expect("ws sessions lock").contains_key(session_hash)
    }

    /// A reachable socket of this session subscribed to `topic` (`on`), or stopped being one.
    pub fn session_topic(&self, session_hash: &[u8], topic: &str, on: bool) {
        let mut map = self.ws_topics.lock().expect("ws topics lock");
        if on {
            *map.entry(session_hash.to_vec()).or_default().entry(topic.to_string()).or_insert(0) += 1;
            return;
        }
        let Some(topics) = map.get_mut(session_hash) else { return };
        match topics.get_mut(topic) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                topics.remove(topic);
            }
        }
        if topics.is_empty() {
            map.remove(session_hash);
        }
    }

    /// Is an event on each of `topics` handed to a reachable socket of this session? False for
    /// no topics at all: a wake that cannot say what it is for is never skipped.
    pub fn session_handed<S: AsRef<str>>(&self, session_hash: &[u8], topics: &[S]) -> bool {
        let map = self.ws_topics.lock().expect("ws topics lock");
        let Some(have) = map.get(session_hash) else { return false };
        !topics.is_empty() && topics.iter().all(|t| have.contains_key(t.as_ref()))
    }
}

/// session hash → topic → number of reachable sockets subscribed to it.
pub type SessionTopics = HashMap<Vec<u8>, HashMap<String, u32>>;

/// Current time as unix milliseconds (the schema's timestamp convention).
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before 1970")
        .as_millis() as i64
}

/// Fresh v4 UUID string (the schema's id convention).
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A switch that is ON unless the operator turns it off (`0`, `false`, `no`, `off`). The
/// in-process test state leaves both strict modes off, so each test opts in by itself.
/// A switch that is OFF unless the operator turns it on (`1`, `true`, `yes`, `on`).
fn env_off_by_default(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

fn env_on_by_default(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"),
        Err(_) => !cfg!(test),
    }
}
