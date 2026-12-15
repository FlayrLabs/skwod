//! 0.58 channel rename, channel delete and pins, end to end through the `SkwodClient` surface
//! the apps use, against a REAL skwod-server process (`SKWOD_TEST_SERVER_BIN`, or a debug build
//! of `../../server`): Alice owns the skwod, Bob and Carol are members.
//!
//! - a rename is seen by every member as a bound name, and still reads as the legacy name the
//!   way an older app reads it; a member without Manage Channels cannot rename;
//! - pins: the owner pins, members see the pinned message from what they opened, a member
//!   without Manage Messages cannot pin;
//! - delete: only the owner (refused locally for Bob, and by the host for a bare older-app
//!   DELETE); the owner's statement wipes the channel on her device and on Bob's (who opened it):
//!   history, aux scope, reactions, keys; Carol, who only listed and fetched it, keeps her copy
//!   (shown as a removed channel) until she deletes it herself.
//!
//! Skips gracefully if the server can't build.

use std::process::{Child, Command};
use std::sync::{Arc, Once};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use skwod_core::{Message, SkwodClient};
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
    join_code: Option<String>,
    child: Child,
    base: String,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start() -> Option<Server> {
    if !build_server() {
        eprintln!("SKIP: could not build skwod-server");
        return None;
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(server_bin())
        .args(["run", "--listen", &format!("127.0.0.1:{port}"), "--admin-listen", "off", "--data"])
        .arg(dir.path().join("data"))
        .env_remove("SKWOD_OPEN_SIGNUP")
        .env("SKWOD_NO_P2P", "true")
        .env("SKWOD_BLOB_FREE_FLOOR_MB", "0")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn server");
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
    let base = format!("http://127.0.0.1:{port}");
    let server = Server { join_code: rx.recv_timeout(Duration::from_secs(60)).ok(), child, base, _dir: dir };
    let http = reqwest::Client::new();
    for _ in 0..600 {
        if http.get(format!("{}/health", server.base)).send().await.map(|r| r.status().is_success()).unwrap_or(false) {
            return Some(server);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("server never became healthy");
}

fn key(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

struct World {
    server: Server,
    caches: tempfile::TempDir,
    alice: String,
    alice_token: String,
    bob: String,
    bob_token: String,
    carol: String,
    phone: Arc<SkwodClient>,
    bobs: Arc<SkwodClient>,
    carols: Arc<SkwodClient>,
    server_id: String,
    space_key: [u8; 32],
}

impl World {
    fn everyone(&self) -> [(&Arc<SkwodClient>, &String); 3] {
        [(&self.phone, &self.alice), (&self.bobs, &self.bob), (&self.carols, &self.carol)]
    }

    async fn pump(&self) {
        for _ in 0..3 {
            for (c, me) in self.everyone() {
                let _ = c.process_control_inbox(me.clone()).await;
            }
        }
    }

    async fn key_channel(&self, channel: &str) {
        for (c, me) in self.everyone() {
            c.sync_channel_membership(channel.to_string(), self.server_id.clone(), me.clone()).await.expect("share channel key");
        }
        self.pump().await;
    }

    async fn raw(&self, method: reqwest::Method, path: &str, token: &str, body: Option<serde_json::Value>) -> (u16, serde_json::Value) {
        let mut req = reqwest::Client::new().request(method, format!("{}{path}", self.server.base)).bearer_auth(token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let res = req.send().await.unwrap();
        let status = res.status().as_u16();
        (status, res.json().await.unwrap_or(serde_json::Value::Null))
    }

    /// A channel's row in the host's listing, as any member's app receives it.
    async fn listed(&self, channel: &str) -> Option<serde_json::Value> {
        let (_, v) = self.raw(reqwest::Method::GET, &format!("/api/servers/{}/channels", self.server_id), &self.bob_token, None).await;
        v["channels"].as_array().unwrap().iter().find(|c| c["channel_id"] == channel).cloned()
    }
}

async fn world() -> Option<World> {
    let server = start().await?;
    let caches = tempfile::tempdir().unwrap();
    let path = |n: &str| caches.path().join(n).to_string_lossy().to_string();
    let signup = |name: &'static str, code: String| {
        let base = server.base.clone();
        async move { ApiClient::new(&base).signup_with_code(name, "password123", Some(&code)).await.unwrap_or_else(|e| panic!("signup {name}: {e}")) }
    };
    let a = signup("alice", server.join_code.clone().expect("a fresh instance prints its join code")).await;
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
    let invite = || async { phone.invite_to_space(space.server_id.clone(), "code".into(), None).await.expect("invite") };
    let b = signup("bobby", invite().await).await;
    let c = signup("carol", invite().await).await;
    let join = |who: Arc<SkwodClient>, user_id: String| {
        let (phone, server_id) = (phone.clone(), space.server_id.clone());
        async move {
            who.register_device().await.expect("register");
            let invite = phone.invite_to_space(server_id.clone(), "code".into(), None).await.unwrap();
            assert!(who.join_by_code(invite).await.unwrap().pending);
            phone.approve_join_request(server_id.clone(), user_id.clone()).await.unwrap();
            phone.approve_member(server_id, user_id).await.unwrap();
        }
    };
    let bobs = client(&b.token, "bob.sqlite3", 'c').await;
    join(bobs.clone(), b.user_id.clone()).await;
    let carols = client(&c.token, "carol.sqlite3", 'e').await;
    join(carols.clone(), c.user_id.clone()).await;
    let mut space_key = [0u8; 32];
    space_key.copy_from_slice(&hex::decode(&space.space_key_hex).unwrap());
    let w = World {
        server,
        caches,
        alice: a.user_id,
        alice_token: a.token,
        bob: b.user_id,
        bob_token: b.token,
        carol: c.user_id,
        phone,
        bobs,
        carols,
        server_id: space.server_id,
        space_key,
    };
    w.pump().await;
    Some(w)
}

/// Every place in a cache file (opened as the app opens it) where any of `needles` appears:
/// `(table, needle)`. `skip` names tables not scanned.
fn traces(path: &std::path::Path, key: char, needles: &[&str], skip: &[&str]) -> Vec<(String, String)> {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.pragma_update(None, "key", format!("x'{}'", std::iter::repeat_n(key, 64).collect::<String>())).unwrap();
    let tables: Vec<String> = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").unwrap().query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    let mut out = Vec::new();
    for t in tables.iter().filter(|t| !skip.contains(&t.as_str())) {
        let mut stmt = conn.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let cols = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for i in 0..cols {
                let bytes: Vec<u8> = match row.get_ref(i).unwrap() {
                    rusqlite::types::ValueRef::Text(b) | rusqlite::types::ValueRef::Blob(b) => b.to_vec(),
                    _ => continue,
                };
                for n in needles {
                    if bytes.windows(n.len()).any(|w| w == n.as_bytes()) {
                        out.push((t.clone(), n.to_string()));
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// What people wrote (membership notices are rows too; they are not counted).
fn texts(rows: &[Message]) -> Vec<String> {
    rows.iter().filter(|m| !m.is_deleted && !m.is_system).filter_map(|m| m.content.clone()).collect()
}

/// How an app from before 0.58 reads a channel name: the legacy column, the shared AAD.
fn legacy_name(space_key: &[u8; 32], listed: &serde_json::Value) -> Option<String> {
    let sealed = B64.decode(listed["name_ciphertext"].as_str()?).ok()?;
    String::from_utf8(skwod_crypto::aead::open(space_key, b"skwod/space-name", &sealed)?).ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rename_reaches_every_member_bound_and_older_apps_still_read_it() {
    let Some(w) = world().await else { return };
    let channel = w.phone.create_channel(w.server_id.clone(), "plans".into()).await.expect("create");
    // Create-then-seal: the new channel has a bound name at once.
    let listed = w.listed(&channel).await.unwrap();
    assert!(listed["name_v2_ciphertext"].is_string(), "{listed}");
    for (c, _) in w.everyone() {
        let ch = c.list_channels(w.server_id.clone()).await.unwrap().into_iter().find(|c| c.channel_id == channel).unwrap();
        assert_eq!((ch.name.as_deref(), ch.name_bound), (Some("plans"), true));
    }
    // The owner renames; Bob and Carol see the bound name.
    assert_eq!(w.phone.rename_channel(channel.clone(), "  trip plans ".into(), None).await.unwrap(), "trip plans");
    for (c, _) in w.everyone() {
        let ch = c.list_channels(w.server_id.clone()).await.unwrap().into_iter().find(|c| c.channel_id == channel).unwrap();
        assert_eq!((ch.name.as_deref(), ch.name_bound), (Some("trip plans"), true));
    }
    // An older app reads the legacy column: the rename shows there too.
    assert_eq!(legacy_name(&w.space_key, &w.listed(&channel).await.unwrap()).as_deref(), Some("trip plans"));
    // A member without Manage Channels cannot rename (escalation), and nothing changed.
    assert!(w.bobs.rename_channel(channel.clone(), "mine now".into(), None).await.is_err());
    assert_eq!(legacy_name(&w.space_key, &w.listed(&channel).await.unwrap()).as_deref(), Some("trip plans"));
    // The name rules are checked before anything is sent.
    assert!(w.phone.rename_channel(channel.clone(), "a\u{202E}b".into(), None).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn pins_and_a_delete_that_reaches_the_members_who_opened_the_channel() {
    let Some(w) = world().await else { return };
    let channel = w.phone.create_channel(w.server_id.clone(), "plans".into()).await.expect("create");
    w.key_channel(&channel).await;
    // Bob opens the channel from the skwod's list (what confirms where it belongs on his
    // device; Alice created it); Carol only lists and reads it. Alice and Bob write.
    assert!(w.bobs.channel_opened(w.server_id.clone(), channel.clone()).await);
    w.phone.send_channel_message(channel.clone(), "meet at 6".into()).await.unwrap();
    let bobs_msg = w.bobs.send_channel_message(channel.clone(), "bob's idea".into()).await.unwrap();
    w.bobs.add_reaction(channel.clone(), bobs_msg.clone(), "👍".into()).await.unwrap();
    for (c, me) in w.everyone() {
        let got = texts(&c.fetch_channel_messages(channel.clone(), me.clone()).await.unwrap());
        assert!(got.contains(&"bob's idea".to_string()) && got.contains(&"meet at 6".to_string()), "{got:?}");
        let _ = c.list_channels(w.server_id.clone()).await.unwrap();
    }

    // ---- pins ----
    assert!(w.bobs.set_pinned(channel.clone(), bobs_msg.clone(), true).await.is_err(), "Bob has no Manage Messages");
    w.phone.set_pinned(channel.clone(), bobs_msg.clone(), true).await.expect("the owner pins");
    for (c, _) in w.everyone() {
        let pins = c.pins(channel.clone()).await.unwrap();
        assert_eq!(pins.len(), 1);
        assert!(pins[0].readable, "each member shows it from what it opened");
        assert_eq!(pins[0].message.as_ref().unwrap().content.as_deref(), Some("bob's idea"));
        assert_eq!(pins[0].pinned_by.as_deref(), Some(w.alice.as_str()));
    }
    // A pin of an id this device never opened shows as unreadable, never as host-supplied text.
    let fresh = w.phone.send_channel_message(channel.clone(), "only on the host".into()).await.unwrap();
    w.phone.set_pinned(channel.clone(), fresh.clone(), true).await.unwrap();
    let carol_pins = w.carols.pins(channel.clone()).await.unwrap();
    let p = carol_pins.iter().find(|p| p.message_id == fresh).unwrap();
    assert!(!p.readable && p.message.is_none());

    // ---- delete ----
    // Not the owner: refused before anything is sent. A bare DELETE (an older app's) is
    // refused by the host for everyone.
    assert!(w.bobs.delete_channel(channel.clone()).await.is_err());
    let (status, _) = w.raw(reqwest::Method::DELETE, &format!("/api/channels/{channel}"), &w.bob_token, None).await;
    assert_eq!(status, 403);
    let (status, _) = w.raw(reqwest::Method::DELETE, &format!("/api/channels/{channel}"), &w.alice_token, None).await;
    assert_eq!(status, 426, "an older app's unsigned delete");
    assert!(w.listed(&channel).await.is_some());

    w.phone.delete_channel(channel.clone()).await.expect("the owner deletes");
    assert!(w.listed(&channel).await.is_none());
    // The owner's own copy is gone at once.
    assert!(w.phone.history(format!("channel:{channel}")).await.is_empty());
    assert!(!w.phone.list_channels(w.server_id.clone()).await.unwrap().iter().any(|c| c.channel_id == channel));

    // Bob (the channel is confirmed on his device) reads the statement.
    assert_eq!(w.bobs.sync_channel_deletions(w.server_id.clone()).await.unwrap(), 1);
    assert!(w.bobs.history(format!("channel:{channel}")).await.is_empty(), "Bob's history of the channel");
    assert!(w.bobs.history(format!("aux:{channel}")).await.is_empty());
    assert!(w.bobs.channel_reactions(channel.clone()).await.is_empty());
    assert!(!w.bobs.list_channels(w.server_id.clone()).await.unwrap().iter().any(|c| c.channel_id == channel));
    assert!(w.bobs.removed_channels(w.server_id.clone()).await.unwrap().is_empty());
    // Asking again changes nothing (the statement is not taken twice).
    assert_eq!(w.bobs.sync_channel_deletions(w.server_id.clone()).await.unwrap(), 0);
    // The app is told, once, so it can drop what it keeps itself (drafts, search, files).
    assert_eq!(w.bobs.take_wiped_channels().await, vec![channel.clone()]);
    assert!(w.bobs.take_wiped_channels().await.is_empty());
    // Nothing of the channel is left anywhere in Bob's cache: no message id in any table, and
    // the channel id only in the engine's own state (which keeps the accepted statement, so
    // the channel can never come back).
    let bob_cache = w.caches.path().join("bob.sqlite3");
    assert_eq!(traces(&bob_cache, 'c', &[&bobs_msg, &fresh], &[]), Vec::<(String, String)>::new(), "message ids left in Bob's cache");
    assert_eq!(traces(&bob_cache, 'c', &[&channel], &["sessions"]), Vec::<(String, String)>::new(), "the channel id left in Bob's cache");

    // Carol only listed and read it (never opened it from the list): the host's listing alone
    // never places a channel for an owner's statement to act on. Her copy stays, offered as a
    // removed channel; the channel leaves her list.
    assert_eq!(w.carols.sync_channel_deletions(w.server_id.clone()).await.unwrap(), 0);
    assert!(!w.carols.list_channels(w.server_id.clone()).await.unwrap().iter().any(|c| c.channel_id == channel));
    assert!(texts(&w.carols.history(format!("channel:{channel}")).await).contains(&"bob's idea".to_string()));
    let removed = w.carols.removed_channels(w.server_id.clone()).await.unwrap();
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert_eq!((removed[0].channel_id.as_str(), removed[0].name.as_deref()), (channel.as_str(), Some("plans")));
    assert!(w.carols.take_wiped_channels().await.is_empty(), "nothing was wiped on Carol's device");
    w.carols.forget_channel_copy(channel.clone()).await;
    assert!(w.carols.history(format!("channel:{channel}")).await.is_empty());
    assert_eq!(w.carols.take_wiped_channels().await, vec![channel.clone()]);
    assert!(w.carols.removed_channels(w.server_id.clone()).await.unwrap().is_empty());

    // The statement is there for any member who comes back later, and only theirs.
    let (status, v) = w.raw(reqwest::Method::GET, &format!("/api/servers/{}/statements?kind=channel-delete", w.server_id), &w.bob_token, None).await;
    assert_eq!(status, 200);
    assert_eq!(v["statements"][0]["object"], channel.as_str());
}
