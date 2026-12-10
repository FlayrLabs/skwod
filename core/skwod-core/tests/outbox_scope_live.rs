//! The outbox holds back only the conversation a rate limit is about.
//!
//! Field report (0.54): "my messages stopped for everyone in the main channel until I accepted
//! the friend's new key". A direct message to one contact kept fetching that contact's prekey
//! bundles and hit the server's per-target limit (`e2ee_bundle_target`: 15 a minute, 60 an hour,
//! per (caller ACCOUNT, target) — the owner's phone and Mac share it). The outbox read the 429
//! as "the network is away" and held EVERY later entry, in every conversation, for that pass,
//! on every pass. Against a real skwod-server: Alice (one device) has used up her bundle budget
//! for Dave (whom she has never written to), queues a DM to Dave FIRST, then a channel message
//! and a DM to Carol. The channel and Carol must go out; only Dave's DM waits — with a backoff,
//! not knocking again on every flush.
//!
//! Skips gracefully if the server can't build.

use std::process::{Child, Command};
use std::sync::{Arc, Once};
use std::time::Duration;

use skwod_core::SkwodClient;
use skwod_sync::ApiClient;

static BUILD: Once = Once::new();
const PASSWORD: &str = "password123";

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

struct ServerGuard {
    child: Child,
    _dir: tempfile::TempDir,
    base: String,
}
impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start() -> Option<ServerGuard> {
    if !build_server() {
        eprintln!("SKIP: could not build skwod-server");
        return None;
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let child = Command::new(server_bin())
        .args(["run", "--listen", &format!("127.0.0.1:{port}"), "--data"])
        .arg(dir.path())
        .env("SKWOD_DEV_NO_OWNER", "1")
        .env("SKWOD_NO_P2P", "true")
        .env("SKWOD_BLOB_FREE_FLOOR_MB", "0")
        .spawn()
        .ok()?;
    let guard = ServerGuard { child, _dir: dir, base: format!("http://127.0.0.1:{port}") };
    let http = reqwest::Client::new();
    for _ in 0..600 {
        if http.get(format!("{}/health", guard.base)).send().await.map(|r| r.status().is_success()).unwrap_or(false) {
            return Some(guard);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("server never became healthy");
}

fn key(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

async fn install(server: &ServerGuard, caches: &tempfile::TempDir, user: &str, file: &str, k: char) -> (Arc<SkwodClient>, String) {
    let token = ApiClient::new(&server.base).login(user, PASSWORD).await.expect("login").token;
    let client = SkwodClient::new(server.base.clone(), token.clone());
    client.attach_cache(caches.path().join(file).to_string_lossy().to_string(), key(k)).await.expect("attach");
    (client, token)
}

async fn settle(clients: &[(&Arc<SkwodClient>, &String)]) {
    for _ in 0..3 {
        for (c, me) in clients {
            let _ = c.process_control_inbox((*me).clone()).await;
        }
    }
}

fn written(rows: &[skwod_core::Message]) -> Vec<String> {
    rows.iter().filter(|m| !m.is_deleted && !m.is_system && !m.is_undecryptable).filter_map(|m| m.content.clone()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rate_limited_contact_holds_only_its_own_conversation() {
    let Some(server) = start().await else { return };
    let caches = tempfile::tempdir().unwrap();
    let a = ApiClient::new(&server.base).signup("alice", PASSWORD).await.unwrap();
    let c = ApiClient::new(&server.base).signup("carol", PASSWORD).await.unwrap();
    let d = ApiClient::new(&server.base).signup("dave", PASSWORD).await.unwrap();
    // Carol hosts: Alice and Dave join. Alice has never written to Dave and holds no session
    // with him (she has not handed out a channel key yet either).
    let (carols, _) = install(&server, &caches, "carol", "carol.sqlite3", 'c').await;
    carols.register_device().await.unwrap();
    let space = carols.create_space("Crew".into(), "general".into()).await.unwrap();
    let mut joined = Vec::new();
    for (user, id, file, k) in [("alice", &a.user_id, "alice.sqlite3", 'a'), ("dave", &d.user_id, "dave.sqlite3", 'd')] {
        let (who, token) = install(&server, &caches, user, file, k).await;
        who.register_device().await.unwrap();
        let invite = carols.invite_to_space(space.server_id.clone(), "code".into(), None).await.unwrap();
        assert!(who.join_by_code(invite).await.unwrap().pending);
        carols.approve_join_request(space.server_id.clone(), id.clone()).await.unwrap();
        carols.approve_member(space.server_id.clone(), id.clone()).await.unwrap();
        joined.push((who, token));
    }
    let (alice, alice_token) = joined.remove(0);
    let daves = joined.remove(0).0;
    let all = [(&alice, &a.user_id), (&carols, &c.user_id), (&daves, &d.user_id)];
    // (Dave stays quiet until the end: anything he sent Alice would give her a session with him.)
    settle(&[(&alice, &a.user_id), (&carols, &c.user_id)]).await;
    carols.sync_channel_membership(space.channel_id.clone(), space.server_id.clone(), c.user_id.clone()).await.expect("key the channel");
    settle(&[(&alice, &a.user_id), (&carols, &c.user_id)]).await;
    // Alice and Carol have a DM going.
    let dm_carol = carols.open_dm(a.user_id.clone()).await.unwrap();
    carols.send_dm(dm_carol.clone(), a.user_id.clone(), String::new(), "carol: hi".into()).await.unwrap();
    settle(&[(&alice, &a.user_id), (&carols, &c.user_id)]).await;
    alice.send_dm(dm_carol.clone(), c.user_id.clone(), String::new(), "alice: hi".into()).await.unwrap();
    let dm_dave = alice.open_dm(d.user_id.clone()).await.unwrap();

    // Alice's account has used up its bundle budget for Dave (her other device, say).
    let api = ApiClient::new(&server.base).with_token(alice_token);
    let mut limited = false;
    for _ in 0..61 {
        let r = api
            .post("/api/e2ee/prekey-bundle", serde_json::json!({ "protocol_version": skwod_crypto::PROTOCOL_VERSION, "user_id": d.user_id, "device_id": "none" }))
            .await;
        limited |= matches!(r, Err(skwod_sync::ClientError::Status { status: 429, .. }));
    }
    assert!(limited, "the bundle limit for dave was reached");

    // Dave's DM first, then the channel and Carol.
    alice.queue_dm(dm_dave.clone(), vec![d.user_id.clone()], "to dave".into(), None, Vec::new()).await.unwrap();
    alice.queue_channel_message(space.channel_id.clone(), "to the channel".into(), None, Vec::new(), Vec::new()).await.unwrap();
    alice.queue_dm(dm_carol.clone(), vec![c.user_id.clone()], "to carol".into(), None, Vec::new()).await.unwrap();
    let mut failures = Vec::new();
    for pass in 0..3 {
        let report = alice.flush_outbox().await;
        println!("flush {pass}: {report:?}");
    }
    let pending = alice.pending_sends(None).await;
    println!("pending: {:?}", pending.iter().map(|p| (&p.scope, &p.state, p.attempts, &p.error)).collect::<Vec<_>>());
    for scope in [format!("channel:{}", space.channel_id), format!("dm:{dm_carol}")] {
        if pending.iter().any(|p| p.scope == scope) {
            failures.push(format!("{scope} is still queued behind dave's rate limit"));
        }
    }
    match pending.iter().find(|p| p.scope == format!("dm:{dm_dave}")) {
        Some(p) if p.state == "sending" && p.attempts == 1 => {}
        Some(p) => failures.push(format!("dave's DM: state {} after {} attempts ({:?}) — expected waiting, tried once, backing off", p.state, p.attempts, p.error)),
        None => failures.push("dave's DM left the queue while his bundles are rate-limited".into()),
    }
    settle(&all).await;
    let _ = carols.fetch_channel_messages(space.channel_id.clone(), c.user_id.clone()).await;
    if !written(&carols.history(format!("channel:{}", space.channel_id)).await).contains(&"to the channel".to_string()) {
        failures.push("carol did not read the channel message".into());
    }
    let _ = carols.sync_dms().await;
    if !written(&carols.history(format!("dm:{dm_carol}")).await).contains(&"to carol".to_string()) {
        failures.push("carol did not get her DM".into());
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
