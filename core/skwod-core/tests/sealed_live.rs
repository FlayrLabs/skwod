//! Build 53: sealed-sender deposits on a connection of their own, against a REAL skwod-server
//! reached over p2p (its own iroh endpoint, no relays, no lookups: the member dials the host's
//! loopback UDP port).
//!
//! The QUIC handshake authenticates the dialing endpoint's key to the host, so the node ids
//! compared here — the session's member and the throwaways the deposits went over — are exactly
//! what the host sees. (The host does not report the ids it sees; the in-process host test in
//! `p2p.rs`, `the_host_sees_a_deposit_come_from_another_endpoint_than_the_depositor`, records
//! them on the host side.) What this test adds: the real server admits, answers and counts
//! deposits from throwaway endpoints exactly like any others.
//!
//! Skips gracefully if the server can't build.

use std::process::{Child, Command, Stdio};
use std::sync::Once;
use std::time::Duration;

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

struct ServerGuard {
    child: Child,
    _dir: tempfile::TempDir,
    base: String,
    udp: u16,
}
impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A free UDP port on loopback (closed again at once; the server binds it next).
fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn start() -> Option<ServerGuard> {
    if !build_server() {
        eprintln!("SKIP: could not build skwod-server");
        return None;
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let udp = free_udp_port();
    let dir = tempfile::tempdir().unwrap();
    let child = Command::new(server_bin())
        .args(["run", "--listen", &format!("127.0.0.1:{port}"), "--data"])
        .arg(dir.path())
        .env("SKWOD_DEV_NO_OWNER", "1")
        // p2p ON, strictly without relays (and so without n0 DNS), on a known port.
        .env("SKWOD_PUBLIC_FALLBACK", "false")
        .env("SKWOD_P2P_PORT", udp.to_string())
        .env("SKWOD_BLOB_FREE_FLOOR_MB", "0")
        .stdout(Stdio::null())
        .spawn()
        .ok()?;
    let guard = ServerGuard { child, _dir: dir, base: format!("http://127.0.0.1:{port}"), udp };
    let http = reqwest::Client::new();
    for _ in 0..600 {
        if http.get(format!("{}/health", guard.base)).send().await.map(|r| r.status().is_success()).unwrap_or(false) {
            return Some(guard);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!("SKIP: server did not come up");
    None
}

const DEPOSIT: &str = "/api/e2ee/sealed/send";

/// Envelopes for a device that does not exist: the server takes the request (it is a deposit
/// like any other) and answers "gone" for each.
fn batch() -> serde_json::Value {
    use base64::Engine as _;
    let b64 = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![7u8; n]);
    serde_json::json!({ "messages": [{ "user_id": "nobody", "device_id": "nothing", "delivery_key": b64(32), "envelope": b64(64) }] })
}

/// Build 53 (a) + (b), live: the depositor's signed-in requests come from its member's node id;
/// each deposit batch from a throwaway's — never the member's, and another one per batch — and
/// the real server answers every deposit. The deposit and the throwaway carry no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_host_gets_deposits_from_throwaway_endpoints() {
    let Some(server) = start().await else { return };
    // An account, signed up over https-style TCP; the session is then used over p2p.
    let tcp = ApiClient::new(server.base.clone());
    let alice = tcp.signup("alice53", "correct horse battery staple 53").await.unwrap();
    let signed_tcp = ApiClient::new(server.base.clone()).with_token(alice.token.clone());
    let info = signed_tcp.get("/api/instance/p2p").await.unwrap();
    assert_eq!(info["enabled"], true, "{info}");
    let node = skwod_net::invite::parse_node_id(info["node_id"].as_str().unwrap()).unwrap();
    let host = skwod_net::EndpointAddr::new(node).with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], server.udp)));
    let mut cfg = skwod_net::NetConfig::member();
    cfg.public_fallback = false;
    cfg.discovery = skwod_net::Discovery::None;
    let session = skwod_core::p2p::connect_with(&cfg, host).await.expect("dial the real host over p2p");
    let credential = session.sign_in(alice.token.clone()).await.unwrap();
    let api = ApiClient::new(session.base_url()).with_token(credential);
    let sealed = api.anonymous();

    let me = api.get("/api/auth/me").await.unwrap();
    assert!(me.to_string().contains(&alice.user_id), "signed in over p2p: {me}");
    let started = std::time::Instant::now();
    let answer = sealed.post(DEPOSIT, batch()).await.expect("the real host answered the deposit");
    // (A lower bound for a batch's first request: loopback, no lookup, no relay.)
    eprintln!("first deposit of a batch, dial included: {:?}", started.elapsed());
    assert_eq!(answer["results"][0]["status"], "gone", "{answer}");
    api.get("/api/auth/me").await.unwrap();
    // The next batch, after the first one's window.
    tokio::time::sleep(Duration::from_millis(3_500)).await;
    sealed.post(DEPOSIT, batch()).await.expect("the second batch");
    api.get("/api/auth/me").await.unwrap();

    let member = session.member_id_for_test().expect("the member");
    let throwaways = session.sealed_ids_for_test();
    assert_eq!(throwaways.len(), 2, "one throwaway per batch: {throwaways:?}");
    assert!(!throwaways.contains(&member), "a deposit came from the member's endpoint");
    assert_ne!(throwaways[0], throwaways[1], "two batches, one endpoint");
    assert_ne!(throwaways[0], node.to_z32());

    // The other anonymous requests take the same way and the real host answers them: the trust
    // root, and the session-less pair request — whose proof of work is bound to the throwaway's
    // key (a 428 would mean it was not).
    let root = sealed.get("/api/e2ee/trust-root").await.expect("the trust root, anonymously");
    assert!(root["trust_root_public"].is_string(), "{root}");
    let pair = sealed.post("/api/e2ee/pair-requests", serde_json::json!({
        "username": "alice53", "offer_id": "0".repeat(32), "identity_key": "AA==", "proof": "AA==", "poll_secret": "AA==",
    })).await;
    assert!(!matches!(pair, Err(skwod_sync::ClientError::Status { status: 428, .. })), "the stamp was not accepted: {pair:?}");
    assert!(!matches!(pair, Err(skwod_sync::ClientError::Transport(_) | skwod_sync::ClientError::NotSent { .. } | skwod_sync::ClientError::NoAnswer(_))), "no answer: {pair:?}");
    assert!(!session.sealed_ids_for_test().contains(&member));
    session.disconnect().await;
}
