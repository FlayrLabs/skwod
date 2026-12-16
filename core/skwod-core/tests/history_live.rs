//! 0.57: message history for a new device, against a REAL skwod-server (docs/HISTORY-TRANSFER.md).
//! Skips gracefully if the server can't build.

mod ports;

use std::process::{Child, Command};
use std::sync::Once;
use std::time::Duration;

use skwod_core::SkwodClient;
use skwod_sync::ApiClient;

static BUILD: Once = Once::new();

fn server_manifest() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server/Cargo.toml")
}
fn build_server() -> bool {
    // `SKWOD_TEST_SERVER_BIN=<path>` runs the tests against an already-built server binary
    // (e.g. the release one) instead of building a debug one here.
    if std::env::var_os("SKWOD_TEST_SERVER_BIN").is_some() {
        return true;
    }
    let mut ok = true;
    BUILD.call_once(|| {
        let status = Command::new("cargo")
            .args(["build", "--quiet", "--bin", "skwod", "--manifest-path"])
            .arg(server_manifest())
            .status();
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
    dir: tempfile::TempDir,
    base: String,
}
impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
/// A session of its own for each install: a session speaks for one device (the one it
/// registered or bound), so two clients must never share a token.
async fn fresh_token(base: &str, username: &str, password: &str) -> String {
    ApiClient::new(base).login(username, password).await.expect("login").token
}

fn free_port() -> u16 {
    ports::free_port()
}
/// Pick the port up front so we can build both the listen arg and the base URL.
async fn start() -> Option<ServerGuard> {
    if !build_server() {
        eprintln!("SKIP: could not build skwod-server");
        return None;
    }
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let child = Command::new(server_bin())
        .args(["run", "--listen", &format!("127.0.0.1:{port}"), "--data"])
        .arg(dir.path())
        // A throwaway test instance: open signup is asked for explicitly (`skwod run` otherwise
        // auto-initializes a fresh volume behind a join code), and no p2p endpoint is needed.
        .env("SKWOD_DEV_NO_OWNER", "1")
        .env("SKWOD_NO_P2P", "true")
        .env("SKWOD_QR_PAIRING", "1")
        // A 1 MB per-file limit: the archive must be cut into several chunks to fit it.
        .env("SKWOD_MAX_UPLOAD_MB", "1")
        .spawn()
        .ok()?;
    let guard = ServerGuard { child, dir, base: format!("http://127.0.0.1:{port}") };
    let http = reqwest::Client::new();
    for _ in 0..600 { // up to 60 s: cold start under a parallel test load
        if http.get(format!("{}/health", guard.base)).send().await.map(|r| r.status().is_success()).unwrap_or(false) {
            return Some(guard);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("server never became healthy");
}

fn cache_path(dir: &tempfile::TempDir, name: &str) -> String {
    dir.path().join(name).to_string_lossy().to_string()
}
const KEY_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Link device `b` to the account through device `a`: b shows a code, the user types it into a.
async fn link(a: &SkwodClient, b: &SkwodClient, me: &str) -> String {
    assert!(matches!(b.register_device().await, Err(skwod_core::CoreError::LinkRequired { .. })), "a token alone cannot add a device");
    let code = b.begin_device_link().await.expect("begin link");
    assert_eq!(a.pending_device_links().await.unwrap(), 1);
    assert!(a.approve_device_link(code).await.expect("approve"));
    let dev = b.complete_device_link().await.expect("complete").expect("approved");
    a.process_control_inbox(me.into()).await.unwrap();
    b.process_control_inbox(me.into()).await.unwrap();
    dev
}


/// Every file under the server's data directory, concatenated (to look for plaintext).
fn server_bytes(dir: &std::path::Path) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(b) = std::fs::read(&p) {
                out.extend(b);
            }
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Device A has history; the user links device B with "Also send my message history" on. B asks
/// by itself, A seals and uploads its archive in several chunks (the host's 1 MB file limit),
/// the host holds only ciphertext, B imports it — part-way, then after a restart the rest — and
/// shows it marked as copied from A, with one "history reaches back to" row. A device that was
/// not approved with the switch on, and an import run twice, change nothing.
#[tokio::test]
async fn a_new_device_gets_the_history_sealed_end_to_end() {
    let Some(server) = start().await else { return };
    let caches = tempfile::tempdir().unwrap();
    let sess = ApiClient::new(&server.base).signup("histuser", "password123").await.expect("signup");
    let me = sess.user_id.clone();

    let a = SkwodClient::new(server.base.clone(), fresh_token(&server.base, "histuser", "password123").await);
    assert!(!a.attach_cache(cache_path(&caches, "a.sqlite3"), KEY_A.into()).await.unwrap());
    let dev_a = a.register_device().await.expect("register A");
    let space = a.create_space("History".into(), "general".into()).await.expect("space");
    let channel = space.channel_id.clone();
    let scope = format!("channel:{channel}");

    // Enough history for several 1 MB chunks, a marker to look for on the host, and a deletion.
    let marker = "PLAINTEXT-MARKER-7b3e";
    let filler = "x".repeat(60_000);
    let mut sent = Vec::new();
    for i in 0..30 {
        sent.push(a.send_channel_message(channel.clone(), format!("{marker} {i} {filler}")).await.expect("send"));
    }
    let gone = a.send_channel_message(channel.clone(), "deleted before the transfer".into()).await.unwrap();
    a.delete_channel_message(channel.clone(), gone.clone()).await.unwrap();
    let _ = a.fetch_channel_messages(channel.clone(), me.clone()).await;
    let a_rows = a.history(scope.clone()).await;
    assert!(a_rows.len() >= 31);

    // The user approves B with the switch on.
    a.arm_history_transfer(Some(90)).await.unwrap();
    let b_cache = cache_path(&caches, "b.sqlite3");
    let b = SkwodClient::new(server.base.clone(), fresh_token(&server.base, "histuser", "password123").await);
    assert!(!b.attach_cache(b_cache.clone(), KEY_B.into()).await.unwrap());
    let dev_b = link(&a, &b, &me).await;
    assert!(b.history_waiting().await, "B waits for its other device");

    // B asks by itself; A answers by itself (armed), seals, uploads and offers.
    b.run_history_transfers().await;
    exchange(&a, &b, &me).await;
    assert_eq!(a.run_history_transfers().await, 0, "A's transfer is sent; nothing to do until B answers");
    let out = a.history_transfers().await;
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].direction, out[0].state, out[0].device_id.as_str()), (skwod_core::TransferDirection::Outgoing, skwod_core::TransferStage::Sent, dev_b.as_str()));
    assert!(out[0].rows_done >= 31 && out[0].bytes_total > 1_000_000, "{:?}", out[0]);

    // The host holds ciphertext only.
    let host = server_bytes(server.dir.path());
    assert!(!contains(&host, marker.as_bytes()), "no plaintext on the host");

    // B takes the offer and imports one chunk; then it "restarts" and imports the rest.
    b.process_control_inbox(me.clone()).await.unwrap();
    b.history_import_some_for_test(1).await;
    let part = b.history_transfers().await;
    assert_eq!(part[0].direction, skwod_core::TransferDirection::Incoming);
    assert!(part[0].bytes_done > 0 && part[0].bytes_done < part[0].bytes_total, "part-way: {:?}", part[0]);
    drop(b);
    let b = SkwodClient::new(server.base.clone(), fresh_token(&server.base, "histuser", "password123").await);
    assert!(b.attach_cache(b_cache.clone(), KEY_B.into()).await.unwrap(), "same device, restored");
    // (A new session speaks for this device once bound, as the app does at launch.)
    b.bind_session().await.expect("bind");
    let left = b.run_history_transfers().await;
    assert_eq!(left, 0, "{:?}", b.history_transfers().await);
    let done = b.history_transfers().await;
    assert_eq!(done[0].state, skwod_core::TransferStage::Done, "{:?}", done[0]);

    // What B shows: A's messages, marked as copied from A, the deletion as a tombstone, and the
    // "reaches back to" row.
    let rows = b.history(scope.clone()).await;
    for id in &sent {
        let m = rows.iter().find(|m| &m.message_id == id).expect("transferred");
        assert!(m.content.as_deref().is_some_and(|c| c.starts_with(marker)));
        assert_eq!(m.transferred_from.as_deref(), Some(dev_a.as_str()));
        assert_eq!(m.author_id.as_deref(), Some(skwod_sync::SELF_AUTHOR), "this account's own messages");
    }
    let tomb = rows.iter().find(|m| m.message_id == gone).expect("the deletion travels as a tombstone");
    assert!(tomb.is_deleted && tomb.content.is_none());
    assert_eq!(rows.iter().filter(|m| m.is_system && m.content.as_deref().is_some_and(|c| c.contains("history_imported"))).count(), 1);

    // A hears that B imported it.
    a.process_control_inbox(me.clone()).await.unwrap();
    assert_eq!(a.history_transfers().await[0].state, skwod_core::TransferStage::Done);
    // Run again: nothing more, nothing duplicated.
    a.run_history_transfers().await;
    b.run_history_transfers().await;
    assert_eq!(b.history(scope.clone()).await.len(), rows.len());

    assert!(notices_include(&b, "history_imported").await);

    // A third device approved WITHOUT the switch gets nothing.
    let c = SkwodClient::new(server.base.clone(), fresh_token(&server.base, "histuser", "password123").await);
    assert!(!c.attach_cache(cache_path(&caches, "c.sqlite3"), "cc".repeat(32)).await.unwrap());
    a.disarm_history_transfer().await;
    link(&a, &c, &me).await;
    c.run_history_transfers().await;
    exchange(&a, &c, &me).await;
    a.run_history_transfers().await;
    assert_eq!(a.history_transfers().await.len(), 1, "no export for a device approved with the switch off");
    c.process_control_inbox(me.clone()).await.unwrap();
    c.run_history_transfers().await;
    assert!(c.history_transfers().await.is_empty());
    assert!(c.history(scope.clone()).await.iter().all(|m| m.transferred_from.is_none()));
}

/// `a` takes in what `b` sent. `b`'s session is new to `a`, which holds what came on it until `b`
/// has confirmed the session: one more sync on each side.
async fn exchange(a: &SkwodClient, b: &SkwodClient, me: &str) {
    for _ in 0..2 {
        a.process_control_inbox(me.into()).await.unwrap();
        b.process_control_inbox(me.into()).await.unwrap();
    }
}

async fn notices_include(c: &SkwodClient, kind: &str) -> bool {
    c.take_security_notices().await.iter().any(|n| n.kind == kind)
}

/// From Settings: the new device asks; the other device's user is asked and declines — nothing
/// is sent and the asking device stops waiting.
#[tokio::test]
async fn a_request_from_settings_waits_for_the_user_and_can_be_declined() {
    let Some(server) = start().await else { return };
    let caches = tempfile::tempdir().unwrap();
    let sess = ApiClient::new(&server.base).signup("histask", "password123").await.expect("signup");
    let me = sess.user_id.clone();
    let a = SkwodClient::new(server.base.clone(), fresh_token(&server.base, "histask", "password123").await);
    assert!(!a.attach_cache(cache_path(&caches, "a.sqlite3"), KEY_A.into()).await.unwrap());
    let dev_a = a.register_device().await.expect("register A");
    let space = a.create_space("Ask".into(), "general".into()).await.expect("space");
    a.send_channel_message(space.channel_id.clone(), "hello".into()).await.unwrap();
    let b = SkwodClient::new(server.base.clone(), fresh_token(&server.base, "histask", "password123").await);
    assert!(!b.attach_cache(cache_path(&caches, "b.sqlite3"), KEY_B.into()).await.unwrap());
    let dev_b = link(&a, &b, &me).await;

    b.request_history(dev_a.clone(), Some(30)).await.expect("ask");
    exchange(&a, &b, &me).await;
    assert!(notices_include(&a, "history_request").await);
    let waiting = a.history_requests().await;
    assert_eq!((waiting.len(), waiting[0].device_id.as_str(), waiting[0].window_days), (1, dev_b.as_str(), Some(30)));
    a.run_history_transfers().await;
    assert!(a.history_transfers().await.is_empty(), "nothing is sent before the user says yes");
    assert!(a.decline_history_request(dev_b.clone()).await.unwrap());
    b.process_control_inbox(me.clone()).await.unwrap();
    assert!(notices_include(&b, "history_declined").await);
}
