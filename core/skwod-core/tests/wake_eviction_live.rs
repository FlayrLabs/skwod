//! The owner's report (0.54): with the Mac app open, the iPhone shows no notification; with the
//! Mac app closed, it does. The skwod is reached peer to peer.
//!
//! The lead tested here: a p2p host lets one ACCOUNT hold at most `MAX_PER_ACCOUNT`
//! connections, and a new one that goes over evicts the account's OLDEST
//! (`skwod_net::host::ConnTable`). Every notification-extension wake dials with a fresh key. If
//! the Mac held enough connections, the extension's arrival would evict one of them, the Mac would
//! redial and evict the next oldest, and so on round to the extension itself, cutting it
//! mid-sync. That would match the report only if a cut sync came back as "synced fine, nothing
//! new": the extension then shows its quiet "New activity" line (passive, no banner, no sound).
//!
//! Against a REAL skwod-server with p2p on (loopback only, no relays, no lookups), through the
//! same surface the extension uses (`p2p::connect_with` → `sign_in` → `SkwodClient` on the
//! front → `attach_cache` → `process_notification_inbox` → `history`):
//!
//! - a running app holds ONE signed-in connection per host (`P2pSession` = one `Member`; HTTP,
//!   the realtime socket, blobs and LiveKit are streams on it; sealed-sender throwaways carry no
//!   session and never count for the account). The Mac open + the phone app's own connection +
//!   the extension is 3, under the cap: nothing is evicted and every wake reads its message;
//! - with wakes that left their connections behind (the extension's disconnect is detached;
//!   the host forgets a silent connection after 30 s) the account does go over the cap — and the
//!   one evicted is the OLDEST, the Mac's long-lived connection, never the wake that just
//!   arrived; every wake still reads its message;
//! - an account crowded past the cap with connections that redial (hypothetical) does evict
//!   the extension mid-wake, and the syncs after that cut still read their messages: the
//!   member redials. (A cut while a request is in flight comes back as an error — the front
//!   transport answers `None`, `via_front` makes it `Transport` — read from the code, not
//!   produced here.)
//!
//! And the one way found in which a wake that synced "fine" missed a message: the extension
//! read ONE page (200 envelopes) of the mailbox and ignored `more`. With a backlog, the newest
//! message was simply not read, and the wake could end in the quiet line.
//!
//! Skips gracefully if the server can't build.

mod ports;

use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

use skwod_core::SkwodClient;
use skwod_net::{Discovery, EndpointAddr, Member, NetConfig};
use skwod_sync::ApiClient;

static BUILD: Once = Once::new();

fn server_manifest() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server/Cargo.toml")
}
fn build_server() -> bool {
    if std::env::var_os("SKWOD_TEST_SERVER_BIN").is_some() {
        return true;
    }
    let mut ok = true;
    BUILD.call_once(|| {
        let status = Command::new("cargo").args(["build", "--quiet", "--bin", "skwod", "--manifest-path"]).arg(server_manifest()).status();
        ok = matches!(status, Ok(s) if s.success());
    });
    ok
}
fn server_bin() -> std::path::PathBuf {
    if let Some(bin) = std::env::var_os("SKWOD_TEST_SERVER_BIN") {
        return bin.into();
    }
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server/target/debug/skwod")
}

struct Server {
    child: Child,
    _dir: tempfile::TempDir,
    base: String,
    udp: u16,
    join_code: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An owned instance (join code) with p2p ON, strictly without relays, on a known UDP port.
async fn start() -> Option<Server> {
    if !build_server() {
        eprintln!("SKIP: could not build skwod-server");
        return None;
    }
    let port = ports::free_port();
    let udp = ports::free_port();
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(server_bin())
        .args(["run", "--listen", &format!("127.0.0.1:{port}"), "--admin-listen", "off", "--data"])
        .arg(dir.path())
        .env_remove("SKWOD_OPEN_SIGNUP")
        .env_remove("SKWOD_DEV_NO_OWNER")
        .env_remove("SKWOD_NO_P2P")
        .env("SKWOD_PUBLIC_FALLBACK", "false")
        .env("SKWOD_P2P_PORT", udp.to_string())
        .env("SKWOD_BLOB_FREE_FLOOR_MB", "0")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let (tx, rx) = std::sync::mpsc::channel();
    let out = child.stdout.take().expect("stdout");
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            if let Some(code) = line.strip_prefix("Join code: ") {
                let _ = tx.send(code.trim().to_string());
            }
        }
    });
    let join_code = rx.recv_timeout(Duration::from_secs(60)).ok();
    let server = Server { child, _dir: dir, base: format!("http://127.0.0.1:{port}"), udp, join_code: join_code.unwrap_or_default() };
    let http = reqwest::Client::new();
    for _ in 0..600 {
        if http.get(format!("{}/health", server.base)).send().await.map(|r| r.status().is_success()).unwrap_or(false) {
            return (!server.join_code.is_empty()).then_some(server);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!("SKIP: server did not come up");
    None
}

fn key(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn local_only(mut cfg: NetConfig) -> NetConfig {
    cfg.public_fallback = false;
    cfg.discovery = Discovery::None;
    cfg.portmapper = false;
    cfg
}

struct World {
    _server: Server,
    _caches: tempfile::TempDir,
    alice: String,
    /// Alice's phone install: its session and its cache, as the extension finds them.
    phone_token: String,
    phone_cache: String,
    pinned: String,
    bobs: Arc<SkwodClient>,
    convo: String,
    host: EndpointAddr,
}

impl World {
    /// A session that gives a node Alice's standing on the host. Standing (and with it the
    /// per-account cap) is per ACCOUNT, and only a session of a current, bound install earns it —
    /// a bare log-in that never bound a device does not (`auth.rs`, `install_standing`). Each of
    /// Alice's installs has its own; which one a connection presents changes nothing here.
    async fn alice_token(&self) -> String {
        self.phone_token.clone()
    }
}

/// Alice (phone, owner) and Bob in one space, with a DM between them. Set up over plain HTTP;
/// the phone's client is then dropped — the app is not running when the extension wakes.
async fn world() -> Option<World> {
    let server = start().await?;
    let caches = tempfile::tempdir().unwrap();
    let path = |n: &str| caches.path().join(n).to_string_lossy().to_string();
    let a = ApiClient::new(&server.base).signup_with_code("alice", "password123", Some(&server.join_code)).await.expect("signup alice");
    let pinned = skwod_core::fetch_server_identity(server.base.clone()).await.expect("identity").server_public;
    let client = |token: &str, file: &str, k: char| {
        let (base, token, file, pinned) = (server.base.clone(), token.to_string(), path(file), pinned.clone());
        async move {
            let c = SkwodClient::new(base, token);
            c.attach_cache(file, key(k)).await.unwrap();
            c.set_pinned_server_key(pinned).await.expect("pin the instance key");
            c
        }
    };
    let phone = client(&a.token, "phone.sqlite3", 'a').await;
    phone.register_device().await.expect("register phone");
    let space = phone.create_space("Crew".into(), "general".into()).await.expect("space");
    let invite = phone.invite_to_space(space.server_id.clone(), "code".into(), None).await.expect("invite");
    let b = ApiClient::new(&server.base).signup_with_code("bobby", "password123", Some(&invite)).await.expect("signup bob");
    let bobs = client(&b.token, "bob.sqlite3", 'c').await;
    bobs.register_device().await.expect("register bob");
    let invite = phone.invite_to_space(space.server_id.clone(), "code".into(), None).await.unwrap();
    assert!(bobs.join_by_code(invite).await.unwrap().pending);
    phone.approve_join_request(space.server_id.clone(), b.user_id.clone()).await.unwrap();
    phone.approve_member(space.server_id.clone(), b.user_id.clone()).await.unwrap();
    for _ in 0..2 {
        let _ = phone.process_control_inbox(a.user_id.clone()).await;
        let _ = bobs.process_control_inbox(b.user_id.clone()).await;
    }
    let convo = bobs.open_dm(a.user_id.clone()).await.expect("open dm");
    bobs.send_dm(convo.clone(), a.user_id.clone(), String::new(), "hello".into()).await.expect("first dm");
    let _ = phone.process_control_inbox(a.user_id.clone()).await;
    drop(phone);

    let signed = ApiClient::new(&server.base).with_token(a.token.clone());
    let info = signed.get("/api/instance/p2p").await.expect("p2p info");
    assert_eq!(info["enabled"], true, "{info}");
    let node = skwod_net::invite::parse_node_id(info["node_id"].as_str().unwrap()).unwrap();
    let host = EndpointAddr::new(node).with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], server.udp)));
    let phone_cache = path("phone.sqlite3");
    Some(World { _server: server, _caches: caches, alice: a.user_id, phone_token: a.token, phone_cache, pinned, bobs, convo, host })
}

/// One signed-in connection of Alice's that behaves like a running app's: it makes a signed-in
/// request every `every`, and when the host has closed its connection the next request redials
/// on the same endpoint (`Member::connection`) — which is what a `P2pSession`'s member does.
/// Counts how often the host closed it "replaced by a newer connection".
struct Sibling {
    evicted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

/// Is a connection with this `close_reason` closed? An eviction is counted.
fn closed(reason: Option<impl std::fmt::Display + std::fmt::Debug>, evicted: &AtomicUsize) -> bool {
    let Some(reason) = reason else { return false };
    if format!("{reason} {reason:?}").contains("replaced by a newer connection") {
        evicted.fetch_add(1, Ordering::SeqCst);
    }
    true
}

impl Sibling {
    async fn start(host: EndpointAddr, token: String, every: Option<Duration>) -> Self {
        let member = Member::connect(&local_only(NetConfig::member()), host).await.expect("sibling dial");
        let (evicted, stop) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        // Signed in on this connection now (the host promotes its node).
        let status = skwod_net::proxy::upstream_request(member.clone(), "GET", "/api/auth/me", &token, None, Duration::from_secs(10)).await;
        assert_eq!(status, 200, "a sibling signs in");
        let (e, s) = (evicted.clone(), stop.clone());
        let task = tokio::spawn(async move {
            let mut current = member.connection().await.ok();
            while !s.load(Ordering::SeqCst) {
                match every {
                    Some(every) => tokio::time::sleep(every).await,
                    // Idle (an app the system suspended): it only notices being closed.
                    None => {
                        if let Some(c) = &current {
                            c.closed().await;
                        }
                    }
                }
                // The host may close it while idle, during the request, or while the next
                // connection is asked for (which redials). So the handle is looked at once more
                // before it is given up; once seen closed it is dropped, and so counted once.
                if closed(current.as_ref().and_then(|c| c.close_reason()), &e) {
                    current = None;
                    if every.is_none() {
                        return; // a suspended app does not redial
                    }
                }
                let _ = skwod_net::proxy::upstream_request(member.clone(), "GET", "/api/auth/me", &token, None, Duration::from_secs(10)).await;
                let next = member.connection().await.ok();
                let same = matches!((&current, &next), (Some(c), Some(n)) if c.stable_id() == n.stable_id());
                let gone = closed(current.as_ref().and_then(|c| c.close_reason()), &e);
                current = next.filter(|_| !(same && gone));
            }
            member.close().await;
        });
        Self { evicted, stop, task }
    }

    fn evicted(&self) -> usize {
        self.evicted.load(Ordering::SeqCst)
    }

    async fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        self.task.abort();
    }
}

/// How one extension wake ended, in the extension's own terms (`NotificationService.swift`).
#[derive(Debug, PartialEq, Eq)]
enum Wake {
    /// The new message was read: a banner naming the conversation.
    Announced,
    /// The sync returned Ok and the message is not there: `Found.onlyBackgroundTraffic`, the quiet
    /// "New activity" line — what the owner would see as "no notification". The bug, if any.
    Quiet,
    /// The sync failed: `nil`, the generic audible banner.
    Generic(String),
}

/// The extension's side of a wake for a p2p skwod, as `NotificationDecryptor.newest(in:)` sets
/// it up: a fresh p2p session (a new throwaway key), the stored token signed in on its front, a
/// client on the front presenting the credential, the shared cache attached.
struct Extension {
    session: Arc<skwod_core::p2p::P2pSession>,
    client: Arc<SkwodClient>,
}

impl Extension {
    async fn open(w: &World) -> Result<Self, Wake> {
        let session = skwod_core::p2p::connect_with(&local_only(NetConfig::member()), w.host.clone()).await.map_err(|e| Wake::Generic(e.to_string()))?;
        let credential = session.sign_in(w.phone_token.clone()).await.ok_or_else(|| Wake::Generic("sign-in on the front".into()))?;
        let client = SkwodClient::new(session.base_url(), credential);
        if client.attach_cache(w.phone_cache.clone(), key('a')).await.ok() != Some(true) {
            return Err(Wake::Generic("cache".into()));
        }
        let _ = client.set_pinned_server_key(w.pinned.clone()).await;
        Ok(Self { session, client })
    }

    /// The sync and the read: the inbox in extension mode (`process_notification_inbox`, ONE
    /// call, as the extension makes), then the DM from the cache.
    async fn read(&self, w: &World, expect: &str) -> Wake {
        if let Err(e) = self.client.process_notification_inbox().await {
            return Wake::Generic(e.to_string());
        }
        let rows = self.client.history(format!("dm:{}", w.convo)).await;
        let read = rows.iter().any(|m| m.message_id == expect && !m.is_undecryptable && m.content.as_deref().is_some_and(|t| !t.is_empty()));
        if read {
            Wake::Announced
        } else {
            Wake::Quiet
        }
    }

    async fn connected(&self) -> bool {
        self.session.path().await.kind != "none"
    }
}

/// One whole wake: open, sync, read, disconnect.
async fn wake(w: &World, expect: &str) -> Wake {
    let ext = match Extension::open(w).await {
        Ok(ext) => ext,
        Err(failed) => return failed,
    };
    let outcome = ext.read(w, expect).await;
    ext.session.disconnect().await;
    outcome
}

/// What a real install pair holds: the Mac app open (one connection, busy: its realtime socket,
/// fetches, a redial whenever it is closed), the phone app's own connection left behind when the
/// system suspended it, and the extension's. Well below the cap: nobody is evicted, and every wake
/// reads its message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_mac_open_the_extension_is_never_evicted_and_reads_each_message() {
    let Some(w) = world().await else { return };
    let mac = Sibling::start(w.host.clone(), w.alice_token().await, Some(Duration::from_millis(150))).await;
    let phone_app = Sibling::start(w.host.clone(), w.alice_token().await, None).await;
    for i in 0..4 {
        let id = w.bobs.send_dm(w.convo.clone(), w.alice.clone(), String::new(), format!("are you there? {i}")).await.expect("dm");
        assert_eq!(wake(&w, &id).await, Wake::Announced, "wake {i}");
    }
    assert_eq!(mac.evicted() + phone_app.evicted(), 0, "nothing of Alice's was evicted");
    mac.stop().await;
    phone_app.stop().await;
}

/// Hypothetical: the account crowded past what any real set of installs holds. The extension
/// wakes and syncs once (so it is the account's OLDEST connection), then a full cap of connections
/// that redial whenever they are evicted arrives: the last one's sign-in evicts the extension
/// mid-wake. The wake carries on (its member redials and is signed in again), and messages
/// arrive meanwhile. Not one sync may come back as "synced, nothing new".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_cut_by_eviction_is_never_taken_for_nothing_new() {
    let Some(w) = world().await else { return };
    let ext = match Extension::open(&w).await {
        Ok(ext) => ext,
        Err(failed) => panic!("the extension could not start: {failed:?}"),
    };
    let first = w.bobs.send_dm(w.convo.clone(), w.alice.clone(), String::new(), "first".into()).await.expect("dm");
    assert_eq!(ext.read(&w, &first).await, Wake::Announced, "before the crowd");
    assert!(ext.connected().await);

    let mut crowd = Vec::new();
    for _ in 0..skwod_net::host::MAX_PER_ACCOUNT {
        crowd.push(Sibling::start(w.host.clone(), w.alice_token().await, Some(Duration::from_millis(100))).await);
    }
    // The last sign-in put the account over the cap: the oldest — the extension — is cut.
    let mut cut = false;
    for _ in 0..100 {
        if !ext.connected().await {
            cut = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cut, "the extension's connection was evicted mid-wake");

    let mut outcomes = Vec::new();
    for i in 0..6 {
        let id = w.bobs.send_dm(w.convo.clone(), w.alice.clone(), String::new(), format!("still there? {i}")).await.expect("dm");
        outcomes.push(ext.read(&w, &id).await);
    }
    let evictions: usize = crowd.iter().map(Sibling::evicted).sum();
    ext.session.disconnect().await;
    for s in crowd {
        s.stop().await;
    }
    eprintln!("crowd evictions: {evictions}; syncs after the cut: {outcomes:?}");
    assert!(!outcomes.contains(&Wake::Quiet), "a cut wake was taken for 'nothing new': {outcomes:?}");
}

/// Wakes that leave their connection behind. The extension's `disconnect` runs in a detached
/// task after the banner is handed over, and the system may suspend it first; the host then
/// keeps the connection until its 30 s idle timeout. A busy chat wakes the phone every ~21–26 s,
/// so two or three such connections can be alive next to the Mac's (the test fills the cap). Over it, the one that
/// goes is the account's OLDEST — the Mac's, which redials — never the wake that just arrived.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wakes_left_behind_evict_the_macs_old_connection_never_the_new_wake() {
    let Some(w) = world().await else { return };
    let mac = Sibling::start(w.host.clone(), w.alice_token().await, Some(Duration::from_millis(150))).await;
    // Earlier wakes whose connections are still there (they never close; silent): the account is
    // at its cap.
    let mut left_behind = Vec::new();
    for _ in 1..skwod_net::host::MAX_PER_ACCOUNT {
        left_behind.push(Sibling::start(w.host.clone(), w.alice_token().await, None).await);
    }
    let mut outcomes = Vec::new();
    for i in 0..3 {
        let id = w.bobs.send_dm(w.convo.clone(), w.alice.clone(), String::new(), format!("ping {i}")).await.expect("dm");
        outcomes.push(wake(&w, &id).await);
    }
    let (mac_evicted, others): (usize, usize) = (mac.evicted(), left_behind.iter().map(Sibling::evicted).sum());
    eprintln!("evicted: the Mac {mac_evicted}, the wakes left behind {others}; wakes: {outcomes:?}");
    assert!(outcomes.iter().all(|o| *o == Wake::Announced), "{outcomes:?}");
    assert!(mac_evicted >= 1, "over the cap, the oldest connection — the Mac's — is the one evicted");
    mac.stop().await;
    for s in left_behind {
        s.stop().await;
    }
}

/// A wake that finds more mail than one page of the mailbox (200 envelopes: say the phone was not
/// woken for a while, or sat behind its wake budget, while a group chatted and the Mac sent) must
/// not end with the newest message unread. Before the fix the extension read the OLDEST page,
/// acknowledged it, and stopped: the message that woke the phone was not looked at, and a wake
/// that found nothing to show in that page ended in the quiet line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_reads_past_the_first_page_of_a_full_mailbox() {
    let Some(w) = world().await else { return };
    // A backlog bigger than one page: reactions-only traffic would do; plain DMs are simplest.
    let mut sent = 0;
    while sent < 230 {
        match w.bobs.send_dm(w.convo.clone(), w.alice.clone(), String::new(), format!("backlog {sent}")).await {
            Ok(_) => sent += 1,
            // (The server paces sealed sends per minute.)
            Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
    let newest = w.bobs.send_dm(w.convo.clone(), w.alice.clone(), String::new(), "the one that woke you".into()).await.expect("dm");
    assert_eq!(wake(&w, &newest).await, Wake::Announced, "the newest message is read in the wake it caused");
}
