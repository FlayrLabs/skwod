//! One request that goes wrong holds up only what it is about.
//!
//! Field report (86): "all my messages just say sending…", on iPhone, right after a member on a
//! VPN had joined. Two ways a queue could stand still, each against a real skwod-server behind a
//! proxy that makes ONE request go wrong:
//!
//! - the host answers a request about one channel with a 500: only that channel waits;
//! - the new member's prekey bundle never comes: the channel's key cannot be handed to that one
//!   device, and only the first message pays for finding out, not every one after it.
//!
//! Skips gracefully if the server can't build.

mod ports;

use std::process::{Child, Command};
use std::sync::{Arc, LazyLock, Once};
use std::time::Duration;

use skwod_core::SkwodClient;
use skwod_sync::ApiClient;

static BUILD: Once = Once::new();
/// The test accounts' password: a new one every run, for a throwaway server on this machine.
static PASSWORD: LazyLock<String> = LazyLock::new(|| {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    format!("{:x}-{:x}", std::process::id(), t.as_nanos())
});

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
    let port = ports::free_port();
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

async fn install(base: &str, server: &ServerGuard, caches: &tempfile::TempDir, user: &str, file: &str, k: char) -> (Arc<SkwodClient>, String) {
    let token = ApiClient::new(&server.base).login(user, &PASSWORD).await.expect("login").token;
    let client = SkwodClient::new(base.to_string(), token.clone());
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

/// What the proxy does to a request whose head contains `needle`.
#[derive(Clone)]
enum Fault {
    /// Answers 500 itself.
    Broken(String),
    /// Takes the request and never answers.
    Silent(String),
}

type Faults = Arc<std::sync::Mutex<Vec<Fault>>>;

/// A front for the server: one request per connection, passed on as it is unless a fault matches
/// its request line or body.
async fn proxy(upstream: &str) -> (String, Faults, Arc<std::sync::atomic::AtomicU32>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let faults: Faults = Default::default();
    let hits = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let to = upstream.trim_start_matches("http://").to_string();
    let (f, h) = (faults.clone(), hits.clone());
    tokio::spawn(async move {
        while let Ok((mut app, _)) = listener.accept().await {
            let (to, faults, hits) = (to.clone(), f.clone(), h.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let (head, len) = loop {
                    let mut chunk = [0u8; 8192];
                    let Ok(n) = app.read(&mut chunk).await else { return };
                    if n == 0 { return }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..at]).to_string();
                        let len = head.lines().filter_map(|l| l.split_once(':')).find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<usize>().ok()).unwrap_or(0);
                        break (head, at + 4 + len);
                    }
                };
                while buf.len() < len {
                    let mut chunk = [0u8; 8192];
                    let Ok(n) = app.read(&mut chunk).await else { return };
                    if n == 0 { return }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let line = head.lines().next().unwrap_or_default();
                let body = String::from_utf8_lossy(&buf[head.len()..]).to_string();
                let hit = faults.lock().unwrap().iter().find(|f| match f {
                    Fault::Broken(n) | Fault::Silent(n) => n.split('+').all(|part| line.contains(part) || body.contains(part)),
                }).cloned();
                match hit {
                    Some(Fault::Broken(_)) => {
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = app.write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-type: application/json\r\ncontent-length: 24\r\nconnection: close\r\n\r\n{\"error\":\"server error\"}").await;
                    }
                    Some(Fault::Silent(_)) => {
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_secs(120)).await;
                    }
                    None => {
                        let Ok(mut up) = tokio::net::TcpStream::connect(&to).await else { return };
                        // One request per connection, so every request is looked at.
                        let (first, rest) = head.split_once("\r\n").unwrap_or((&head, ""));
                        let kept: Vec<&str> = rest.lines().filter(|l| !l.to_ascii_lowercase().starts_with("connection:")).collect();
                        let sent = format!("{first}\r\n{}\r\nconnection: close\r\n\r\n", kept.join("\r\n"));
                        let _ = up.write_all(sent.as_bytes()).await;
                        let _ = up.write_all(&buf[head.len() + 4..]).await;
                        let _ = tokio::io::copy(&mut up, &mut app).await;
                    }
                }
            });
        }
    });
    (base, faults, hits)
}

struct Crew {
    server: ServerGuard,
    _caches: tempfile::TempDir,
    faults: Faults,
    hits: Arc<std::sync::atomic::AtomicU32>,
    alice: Arc<SkwodClient>,
    alice_id: String,
    carols: Arc<SkwodClient>,
    carol_id: String,
    space: skwod_core::Space,
}

/// Carol hosts, Alice (behind the proxy) is a member; both have the channel's keys.
async fn crew() -> Option<Crew> {
    let server = start().await?;
    let (front, faults, hits) = proxy(&server.base).await;
    let caches = tempfile::tempdir().unwrap();
    let a = ApiClient::new(&server.base).signup("alice", &PASSWORD).await.unwrap();
    let c = ApiClient::new(&server.base).signup("carol", &PASSWORD).await.unwrap();
    let (carols, _) = install(&server.base, &server, &caches, "carol", "carol.sqlite3", 'c').await;
    carols.register_device().await.unwrap();
    let space = carols.create_space("Crew".into(), "general".into()).await.unwrap();
    let (alice, _) = install(&front, &server, &caches, "alice", "alice.sqlite3", 'a').await;
    alice.register_device().await.unwrap();
    join(&carols, &space.server_id, &alice, &a.user_id).await;
    settle(&[(&alice, &a.user_id), (&carols, &c.user_id)]).await;
    carols.sync_channel_membership(space.channel_id.clone(), space.server_id.clone(), c.user_id.clone()).await.expect("key the channel");
    settle(&[(&alice, &a.user_id), (&carols, &c.user_id)]).await;
    Some(Crew { server, _caches: caches, faults, hits, alice, alice_id: a.user_id, carols, carol_id: c.user_id, space })
}

async fn join(host: &Arc<SkwodClient>, server_id: &str, who: &Arc<SkwodClient>, id: &str) {
    let invite = host.invite_to_space(server_id.to_string(), "code".into(), None).await.unwrap();
    assert!(who.join_by_code(invite).await.unwrap().pending);
    host.approve_join_request(server_id.to_string(), id.to_string()).await.unwrap();
    host.approve_member(server_id.to_string(), id.to_string()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_error_about_one_channel_holds_only_that_channel() {
    let Some(k) = crew().await else { return };
    let dm = k.carols.open_dm(k.alice_id.clone()).await.unwrap();
    k.carols.send_dm(dm.clone(), k.alice_id.clone(), String::new(), "carol: hi".into()).await.unwrap();
    settle(&[(&k.alice, &k.alice_id), (&k.carols, &k.carol_id)]).await;

    k.faults.lock().unwrap().push(Fault::Broken(format!("member-devices+{}", k.space.channel_id)));
    k.alice.queue_channel_message(k.space.channel_id.clone(), "to the channel".into(), None, Vec::new(), Vec::new()).await.unwrap();
    k.alice.queue_dm(dm.clone(), vec![k.carol_id.clone()], "to carol".into(), None, Vec::new()).await.unwrap();
    for _ in 0..3 {
        println!("flush: {:?}", k.alice.flush_outbox().await);
    }
    assert!(k.hits.load(std::sync::atomic::Ordering::SeqCst) > 0, "the fault was met");
    let pending = k.alice.pending_sends(None).await;
    assert!(pending.iter().all(|p| p.scope != format!("dm:{dm}")), "the direct message went out: {pending:?}");
    assert!(pending.iter().any(|p| p.scope == format!("channel:{}", k.space.channel_id) && p.state == "sending"), "the channel's waits: {pending:?}");

    // The host is well again: it goes by itself once its backoff is over.
    k.faults.lock().unwrap().clear();
    for _ in 0..30 {
        if k.alice.flush_outbox().await.pending == 0 { break }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(k.alice.pending_sends(None).await.is_empty(), "and goes when the host is well again");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_who_cannot_be_keyed_slows_only_the_first_message() {
    let Some(k) = crew().await else { return };
    let d = ApiClient::new(&k.server.base).signup("dave", &PASSWORD).await.unwrap();
    let (daves, _) = install(&k.server.base, &k.server, &k._caches, "dave", "dave.sqlite3", 'd').await;
    daves.register_device().await.unwrap();
    k.faults.lock().unwrap().push(Fault::Silent(format!("prekey-bundle+{}", d.user_id)));
    join(&k.carols, &k.space.server_id, &daves, &d.user_id).await;
    settle(&[(&k.alice, &k.alice_id), (&k.carols, &k.carol_id)]).await;

    let mut took = Vec::new();
    for n in 0..3 {
        k.alice.queue_channel_message(k.space.channel_id.clone(), format!("message {n}"), None, Vec::new(), Vec::new()).await.unwrap();
        let t0 = std::time::Instant::now();
        let report = k.alice.flush_outbox().await;
        took.push(t0.elapsed());
        println!("message {n}: {report:?} in {:?}, silent requests so far {}", t0.elapsed(), k.hits.load(std::sync::atomic::Ordering::SeqCst));
    }
    assert!(k.hits.load(std::sync::atomic::Ordering::SeqCst) > 0, "the fault was met");
    assert!(k.alice.pending_sends(None).await.is_empty(), "all of them went out");
    assert!(took[1] < Duration::from_secs(5) && took[2] < Duration::from_secs(5), "only the first waits for the new member's device: {took:?}");
}
