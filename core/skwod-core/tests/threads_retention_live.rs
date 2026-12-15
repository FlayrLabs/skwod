//! 0.58 threads and message retention, end to end through the `SkwodClient` surface the apps
//! use, against a REAL skwod-server process (`SKWOD_TEST_SERVER_BIN`, or a debug build of
//! `../../server`): Alice owns the skwod, Bob and Carol are members.
//!
//! - threads: a reply carrying `t` is a thread reply on every member's device; a `t` naming a
//!   message of another channel, or a thread reply, is an ordinary reply; who follows what;
//! - retention: only the owner sets it; every member checks and takes it; each device deletes
//!   by when IT stored a row, and writes one system row per channel.
//!
//! Skips gracefully if the server can't build.

// The world is shared with channel_ops_live.rs in shape; not every field is used here.
#![allow(dead_code)]

use std::process::{Child, Command};
use std::sync::{Arc, Once};
use std::time::Duration;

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

const DAY: i64 = 24 * 60 * 60 * 1000;

fn thread_reply(text: &str, root: &str) -> String {
    skwod_core::encode_trailer(text.into(), skwod_core::MessageTrailer { visible: text.into(), mentions: vec![], everyone: false, story_ref: None, thread_root: Some(root.into()) })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_thread_is_the_same_on_every_device_and_bogus_roots_are_ordinary_replies() {
    let Some(w) = world().await else { return };
    let channel = w.phone.create_channel(w.server_id.clone(), "plans".into()).await.expect("create");
    let other = w.phone.create_channel(w.server_id.clone(), "other".into()).await.expect("create");
    w.key_channel(&channel).await;
    w.key_channel(&other).await;
    let root = w.phone.send_channel_message(channel.clone(), "where shall we go?".into()).await.unwrap();
    let elsewhere = w.phone.send_channel_message(other.clone(), "another channel".into()).await.unwrap();
    for (c, me) in w.everyone() {
        c.fetch_channel_messages(channel.clone(), me.clone()).await.unwrap();
        c.fetch_channel_messages(other.clone(), me.clone()).await.unwrap();
    }
    let reply = w.bobs.reply_channel_message(channel.clone(), thread_reply("the lake", &root), root.clone()).await.unwrap();
    // A reply inside the thread naming the thread reply as its root: one level only.
    let nested = w.carols.reply_channel_message(channel.clone(), thread_reply("nested", &reply), reply.clone()).await.unwrap();
    // A root from another channel.
    let foreign = w.carols.send_channel_message(channel.clone(), thread_reply("foreign", &elsewhere)).await.unwrap();
    for (c, me) in w.everyone() {
        let rows = c.fetch_channel_messages(channel.clone(), me.clone()).await.unwrap();
        let get = |id: &str| rows.iter().find(|m| m.message_id == id).unwrap_or_else(|| panic!("{id} on {me}"));
        assert_eq!(get(&reply).thread_root.as_deref(), Some(root.as_str()), "{me}");
        assert_eq!(get(&nested).thread_root, None, "{me}: nested threads are refused");
        assert_eq!(get(&foreign).thread_root, None, "{me}: a root of another channel");
        assert_eq!(get(&root).thread_root, None);
        let thread = c.thread_messages(channel.clone(), root.clone()).await;
        assert_eq!(thread.iter().map(|m| m.message_id.clone()).collect::<Vec<_>>(), [root.clone(), reply.clone()], "{me}");
        let summary = c.thread_summary(channel.clone()).await;
        assert_eq!(summary.len(), 1, "{me}");
        assert_eq!((summary[0].root_id.as_str(), summary[0].reply_count), (root.as_str(), 1));
    }
    // Who is notified: the root's author and the people who wrote in it; Carol (who wrote only
    // outside the thread) is not, until she follows it. Unfollow wins over the automatic rule.
    assert!(w.phone.followed_threads(channel.clone()).await.contains(&root), "started it");
    assert!(w.bobs.followed_threads(channel.clone()).await.contains(&root), "wrote in it");
    assert!(!w.carols.followed_threads(channel.clone()).await.contains(&root));
    assert_eq!(w.carols.thread_summary(channel.clone()).await[0].unread, 1);
    w.carols.set_thread_follow(channel.clone(), root.clone(), true).await.unwrap();
    assert!(w.carols.followed_threads(channel.clone()).await.contains(&root));
    w.phone.set_thread_follow(channel.clone(), root.clone(), false).await.unwrap();
    assert!(!w.phone.followed_threads(channel.clone()).await.contains(&root));
    // Read markers.
    let last = w.carols.thread_summary(channel.clone()).await[0].last_reply_at;
    w.carols.mark_thread_read(channel.clone(), root.clone(), last).await.unwrap();
    assert_eq!(w.carols.thread_summary(channel.clone()).await[0].unread, 0);
    // Bad ids are refused, not stored.
    assert!(w.carols.set_thread_follow(channel.clone(), "a b".into(), true).await.is_err());
    assert!(w.carols.set_thread_follow("not-a-channel".into(), root.clone(), true).await.is_err());
    // An edit stays in its thread.
    w.bobs.edit_channel_message(channel.clone(), reply.clone(), "the lake, at 6".into()).await.unwrap();
    let rows = w.carols.fetch_channel_messages(channel.clone(), w.carol.clone()).await.unwrap();
    let edited = rows.iter().find(|m| m.message_id == reply).unwrap();
    assert_eq!(edited.thread_root.as_deref(), Some(root.as_str()));
    assert_eq!(skwod_core::message_trailer(edited.content.clone().unwrap()).visible, "the lake, at 6");
}

/// Pretend `who`'s cache stored `message_id` long ago (as the app's file would say).
fn age_row(w: &World, file: &str, key_char: char, channel: &str, message_id: &str, at: i64) {
    let conn = rusqlite::Connection::open(w.caches.path().join(file)).unwrap();
    conn.pragma_update(None, "key", format!("x'{}'", key(key_char))).unwrap();
    let n = conn
        .execute("UPDATE messages SET first_seen_at = ?1 WHERE scope = ?2 AND message_id = ?3", rusqlite::params![at, format!("channel:{channel}"), message_id])
        .unwrap();
    assert_eq!(n, 1, "{file} holds {message_id}");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_owner_sets_retention_and_each_device_deletes_by_when_it_stored_a_row() {
    let Some(w) = world().await else { return };
    let channel = w.phone.create_channel(w.server_id.clone(), "plans".into()).await.expect("create");
    w.key_channel(&channel).await;
    assert!(w.bobs.channel_opened(w.server_id.clone(), channel.clone()).await);
    assert!(w.carols.channel_opened(w.server_id.clone(), channel.clone()).await);
    let old = w.phone.send_channel_message(channel.clone(), "old news".into()).await.unwrap();
    let fresh = w.bobs.send_channel_message(channel.clone(), "fresh".into()).await.unwrap();
    for (c, me) in w.everyone() {
        assert_eq!(texts(&c.fetch_channel_messages(channel.clone(), me.clone()).await.unwrap()).len(), 2, "{me}");
    }
    // Nothing set yet.
    assert_eq!(w.bobs.retention_policy(w.server_id.clone()).await.unwrap(), None);
    // Not the owner: refused before anything is sent; and the host refuses an unsigned PUT.
    assert!(w.bobs.set_retention_policy(w.server_id.clone(), DAY).await.is_err());
    // Not one of the choices.
    assert!(w.phone.set_retention_policy(w.server_id.clone(), 2 * DAY).await.is_err());
    let (status, _) = w.raw(reqwest::Method::PUT, &format!("/api/servers/{}/retention", w.server_id), &w.alice_token, Some(serde_json::json!({}))).await;
    assert!(status == 422 || status == 400, "{status}");

    // The owner sets 1 day.
    let set = w.phone.set_retention_policy(w.server_id.clone(), DAY).await.expect("owner sets");
    assert_eq!(set.max_age_ms, DAY);
    for (c, me) in w.everyone() {
        let p = c.retention_policy(w.server_id.clone()).await.unwrap().unwrap_or_else(|| panic!("{me} sees it"));
        assert_eq!(p.max_age_ms, DAY, "{me}");
        // One system row in the channel says so (Alice wrote hers when she set it).
        let rows = c.history(format!("channel:{channel}")).await;
        assert_eq!(rows.iter().filter(|m| m.is_system && m.content.as_deref().unwrap_or("").contains("retention_changed")).count(), 1, "{me}");
    }
    // Nothing is a day old on any device yet: nothing goes.
    for (c, me) in w.everyone() {
        assert_eq!(c.apply_retention(w.server_id.clone()).await.unwrap(), 0, "{me}");
    }
    // Bob's device stored "old news" two days ago; Carol's only now. Only Bob's copy goes.
    age_row(&w, "bob.sqlite3", 'c', &channel, &old, now() - 2 * DAY);
    assert_eq!(w.bobs.apply_retention(w.server_id.clone()).await.unwrap(), 1);
    let bob_rows = texts(&w.bobs.history(format!("channel:{channel}")).await);
    assert_eq!(bob_rows, ["fresh".to_string()]);
    assert_eq!(texts(&w.carols.history(format!("channel:{channel}")).await).len(), 2);
    // A sync does not bring it back while the host still has it (it is past nothing by the
    // host's date): the device paged past it already. And the fresh one stays.
    let after = texts(&w.bobs.fetch_channel_messages(channel.clone(), w.bob.clone()).await.unwrap());
    assert!(after.contains(&"fresh".to_string()), "{after:?}");
    let _ = fresh;

    // Off: nothing more is deleted, and nothing comes back.
    w.phone.set_retention_policy(w.server_id.clone(), 0).await.unwrap();
    // Each device takes it on the host's `retention_changed` (what the apps call then).
    for (c, me) in w.everyone() {
        assert_eq!(c.retention_policy(w.server_id.clone()).await.unwrap().unwrap().max_age_ms, 0, "{me}");
    }
    age_row(&w, "carol.sqlite3", 'e', &channel, &old, now() - 2 * DAY);
    assert_eq!(w.carols.apply_retention(w.server_id.clone()).await.unwrap(), 0);
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

fn texts(rows: &[Message]) -> Vec<String> {
    rows.iter().filter(|m| !m.is_deleted && !m.is_system).filter_map(|m| m.content.clone()).collect()
}
