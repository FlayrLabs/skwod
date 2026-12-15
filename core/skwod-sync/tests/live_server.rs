//! Integration tests against a REAL skwod-server process.
//!
//! Builds the server binary once, launches it on an ephemeral data dir + port, and drives the
//! sync client's REST and WebSocket paths end to end. Skips gracefully (with a printed notice)
//! if the server binary can't be built in this environment.

use std::process::{Child, Command};
use std::sync::Once;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use skwod_sync::{ApiClient, Engine, PeerId, RealtimeClient, RtEvent, Session};

static BUILD: Once = Once::new();

fn server_manifest() -> std::path::PathBuf {
    // core/skwod-sync/tests → ../../../server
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
    _dir: tempfile::TempDir,
    base: String,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// Launch a server on `port` against `data_dir`; wait for /health.
async fn launch(port: u16, data_dir: &std::path::Path) -> Option<Child> {
    let mut child = Command::new(server_bin())
        .args(["run", "--listen", &format!("127.0.0.1:{port}"), "--data"])
        .arg(data_dir)
        // A throwaway test instance with no owner and no gate, which only a debug build of the
        // server gives (`skwod run` otherwise auto-initializes a fresh volume behind a join
        // code), and no p2p endpoint is needed.
        .env("SKWOD_DEV_NO_OWNER", "1")
        .env("SKWOD_NO_P2P", "true")
        .spawn()
        .ok()?;
    let http = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");
    // Up to 20 s: a loaded build machine starts a debug server slowly.
    for _ in 0..200 {
        if http.get(format!("{base}/health")).send().await.map(|r| r.status().is_success()).unwrap_or(false) {
            return Some(child);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Never leave a server running behind a launch that gave up.
    let _ = child.kill();
    let _ = child.wait();
    None
}

/// Launch a server on a free port; return None if the build isn't possible here.
async fn start_server() -> Option<ServerGuard> {
    if !build_server() {
        eprintln!("SKIP: could not build skwod-server in this environment");
        return None;
    }
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let child = launch(port, dir.path()).await?;
    Some(ServerGuard { child, _dir: dir, base: format!("http://127.0.0.1:{port}") })
}

#[tokio::test]
async fn rest_signup_and_message_roundtrip() {
    let Some(server) = start_server().await else { return };
    let api = ApiClient::new(&server.base);

    let session = api.signup("syncuser", "password123").await.expect("signup");
    let api = api.with_token(&session.token);

    // Create a server + channel via the generic helpers.
    let srv = api.post("/api/servers", serde_json::json!({ "name_ciphertext": "ZW5j" })).await.unwrap();
    let server_id = srv["server_id"].as_str().unwrap();
    let ch = api
        .post(&format!("/api/servers/{server_id}/channels"), serde_json::json!({ "name_ciphertext": "ZW5j" }))
        .await
        .unwrap();
    let channel_id = ch["channel_id"].as_str().unwrap().to_string();

    // Send an opaque ciphertext and read it back.
    let (msg_id, _) = api.send_channel_message(&channel_id, "b3BhcXVl").await.expect("send");
    let msgs = api.channel_messages(&channel_id, i64::MAX, 50).await.expect("list");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["message_id"].as_str().unwrap(), msg_id);
    assert_eq!(msgs[0]["ciphertext"].as_str().unwrap(), "b3BhcXVl");
}

#[tokio::test]
async fn realtime_delivers_live_message() {
    let Some(server) = start_server().await else { return };
    let api = ApiClient::new(&server.base);
    let session = api.signup("rtuser", "password123").await.expect("signup");
    let api = api.with_token(&session.token);

    let srv = api.post("/api/servers", serde_json::json!({ "name_ciphertext": "ZW5j" })).await.unwrap();
    let server_id = srv["server_id"].as_str().unwrap();
    let ch = api
        .post(&format!("/api/servers/{server_id}/channels"), serde_json::json!({ "name_ciphertext": "ZW5j" }))
        .await
        .unwrap();
    let channel_id = ch["channel_id"].as_str().unwrap().to_string();

    let ws_url = format!("{}/api/ws", server.base.replacen("http", "ws", 1));
    let (rt, mut events) = RealtimeClient::connect(ws_url, session.token.clone());
    rt.subscribe(format!("channel:{channel_id}"));
    // Give the subscribe a beat to register before publishing.
    tokio::time::sleep(Duration::from_millis(200)).await;

    api.send_channel_message(&channel_id, "bGl2ZQ==").await.expect("send");

    // Await the fan-out event.
    let ev = tokio::time::timeout(Duration::from_secs(5), events.recv()).await.expect("event within 5s").expect("event");
    match ev {
        RtEvent::Message { topic, event, payload } => {
            assert_eq!(topic, format!("channel:{channel_id}"));
            assert_eq!(event, "message");
            assert_eq!(payload["ciphertext"].as_str().unwrap(), "bGl2ZQ==");
        }
        other => panic!("expected a message event, got {other:?}"),
    }
}

#[tokio::test]
async fn realtime_reconnects_resubscribes_and_signals_backfill() {
    if !build_server() {
        eprintln!("SKIP: could not build skwod-server");
        return;
    }
    // Fixed port + persistent data dir so we can kill and restart the same instance.
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let base = format!("http://127.0.0.1:{port}");

    let mut child = launch(port, dir.path()).await.expect("first launch");
    let api = ApiClient::new(&base);
    let session = api.signup("reconuser", "password123").await.expect("signup");
    let api = api.with_token(&session.token);
    let srv = api.post("/api/servers", serde_json::json!({ "name_ciphertext": "ZW5j" })).await.unwrap();
    let server_id = srv["server_id"].as_str().unwrap();
    let ch = api
        .post(&format!("/api/servers/{server_id}/channels"), serde_json::json!({ "name_ciphertext": "ZW5j" }))
        .await
        .unwrap();
    let channel_id = ch["channel_id"].as_str().unwrap().to_string();

    let ws_url = format!("ws://127.0.0.1:{port}/api/ws");
    let (rt, mut events) = RealtimeClient::connect(&ws_url, session.token.clone());
    rt.subscribe(format!("channel:{channel_id}"));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Kill the server out from under the live socket.
    child.kill().unwrap();
    child.wait().unwrap();

    // Bring it back on the same port + data dir; the client must reconnect and re-subscribe
    // on its own, then signal that a backfill is due.
    let mut child2 = launch(port, dir.path()).await.expect("relaunch");

    let reconnected = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match events.recv().await {
                Some(RtEvent::Reconnected) => return true,
                Some(_) => continue,
                None => return false,
            }
        }
    })
    .await
    .expect("reconnect within 20s");
    assert!(reconnected, "client should emit Reconnected after the server returns");

    // Prove the resubscription actually took: a fresh send now reaches the socket.
    let (_, _) = api.send_channel_message(&channel_id, "YWZ0ZXI=").await.expect("send after reconnect");
    let ev = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events.recv().await {
                Some(RtEvent::Message { payload, .. }) => return payload,
                Some(_) => continue,
                None => panic!("stream closed"),
            }
        }
    })
    .await
    .expect("message after reconnect");
    assert_eq!(ev["ciphertext"].as_str().unwrap(), "YWZ0ZXI=");

    child2.kill().unwrap();
    child2.wait().unwrap();
}

/// Sign up `name` and register its first device. Returns (session, engine, its address).
async fn user(base: &str, name: &str) -> (Session, Engine, PeerId) {
    let api = ApiClient::new(base);
    let session = api.signup(name, "password123").await.unwrap();
    let mut engine = Engine::new(ApiClient::new(base).with_token(&session.token));
    let device = engine.register().await.expect("register first device");
    let peer = PeerId { user_id: session.user_id.clone(), device_id: device };
    (session, engine, peer)
}

/// A few rounds of inbox sync on every side. What arrives on a session the other side started
/// waits until that side's device proves the session (a challenge one way, the proof back):
/// one sync each way, as the apps do on their own.
async fn settle(sides: &mut [&mut Engine]) {
    for _ in 0..3 {
        for e in sides.iter_mut() {
            e.sync_inbox().await.expect("sync");
            e.ack_inbox().await.expect("ack");
        }
    }
}

/// Put two accounts in one server. Since build 45 that (or a conversation both have written
/// in) is what lets one account look the other up, open a conversation with it and fetch its
/// keys: to a stranger the server answers 404.
async fn meet(host: &mut Engine, guest: &mut Engine) {
    let space = host.create_space("Shared", "general").await.expect("space");
    let code = host.invite_to_space(&space.server_id, "token", None).await.expect("invite");
    assert!(!guest.join_space(&code, &space.space_key_hex, &space.channel_id).await.expect("join").pending);
}

/// Add a device to an existing account the only way there is: linked by one of its devices.
/// The new device shows a code, the user types it into `existing`, the new device completes.
async fn device(base: &str, session: &Session, existing: &mut Engine) -> (Engine, PeerId) {
    // A session of its own: a session speaks for one device (the one it registered), so the
    // new install signs in rather than borrowing the first device's token.
    let me = ApiClient::new(base).with_token(&session.token).get("/api/auth/me").await.expect("me");
    let own = ApiClient::new(base).login(me["username"].as_str().unwrap(), "password123").await.expect("login");
    let mut engine = Engine::new(ApiClient::new(base).with_token(&own.token));
    assert!(matches!(engine.register().await, Err(skwod_sync::EngineError::LinkRequired)), "a token alone cannot add a device");
    let code = engine.begin_link().await.expect("begin link");
    assert_eq!(engine.complete_link().await.unwrap(), None, "not approved yet");
    assert!(existing.approve_link(&code).await.expect("approve link"));
    let device = engine.complete_link().await.expect("complete link").expect("approved");
    // The existing device verifies the newcomer's link signature and tells it about its siblings.
    existing.poll_inbox().await.unwrap();
    engine.poll_inbox().await.unwrap();
    assert!(existing.is_sibling(&device));
    let peer = PeerId { user_id: session.user_id.clone(), device_id: device };
    (engine, peer)
}

fn texts(v: Vec<skwod_sync::InboundMessage>) -> Vec<String> {
    v.into_iter().map(|m| m.text).collect()
}

/// The headline test: accounts with SEVERAL devices register libsignal identities on a real
/// server, fetch each other's PQXDH bundles through the real key directory, and exchange
/// sealed-sender DMs. Every device of the recipient gets the message, the sender's other device
/// gets a synced copy, and the server's DM relay never holds a byte of content.
#[tokio::test]
async fn two_clients_exchange_e2ee_dms_through_real_server() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "alicee2ee").await;
    let (mut alice_mac, _) = device(&server.base, &a_session, &mut alice).await;
    let (b_session, mut bob, bob_peer) = user(&server.base, "bobe2ee").await;
    meet(&mut alice, &mut bob).await;
    let (mut bob_tablet, _) = device(&server.base, &b_session, &mut bob).await;

    let convo = alice.open_dm(&b_session.user_id).await.unwrap();
    assert_eq!(convo, bob.open_dm(&a_session.user_id).await.unwrap());

    // Alice → Bob: one send reaches BOTH of bob's devices, and alice's other device.
    let id1 = alice.send_dm(&convo, &bob_peer, "hello bob, this is E2EE").await.expect("alice send");
    settle(&mut [&mut bob, &mut bob_tablet, &mut alice_mac, &mut alice]).await;
    for (who, engine) in [("bob phone", &mut bob), ("bob tablet", &mut bob_tablet)] {
        let got = engine.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.expect("fetch");
        engine.ack_inbox().await.unwrap();
        assert_eq!(got.len(), 1, "{who}");
        assert_eq!(got[0].text, "hello bob, this is E2EE", "{who}");
        assert_eq!(got[0].author_id, a_session.user_id, "{who}: author comes from the sealed-sender certificate");
        assert_eq!(got[0].message_id, id1, "{who}");
    }
    let synced = alice_mac.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap();
    alice_mac.ack_inbox().await.unwrap();
    assert_eq!(synced.len(), 1, "sender's sibling device gets a synced copy");
    assert_eq!((synced[0].text.as_str(), synced[0].author_id.as_str()), ("hello bob, this is E2EE", skwod_sync::SELF_AUTHOR));

    // Replies ride the established sessions; several rounds step the ratchets both ways.
    for i in 0..4 {
        let msg = format!("bob tablet msg {i}");
        bob_tablet.send_dm(&convo, &alice_peer, &msg).await.unwrap();
        let got = texts(alice.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap());
        alice.ack_inbox().await.unwrap();
        assert_eq!(got, [msg]);
        let reply = format!("alice msg {i}");
        alice.send_dm(&convo, &bob_peer, &reply).await.unwrap();
        let got = texts(bob_tablet.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap());
        bob_tablet.ack_inbox().await.unwrap();
        assert_eq!(got, [reply]);
    }

    // Acked mail is gone: a second sync returns nothing new (and a redelivery would be a rejected
    // duplicate, not a second copy).
    assert!(bob_tablet.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap().is_empty());

    // The server's DM relay holds no message at all — content only ever sat in sealed mailboxes.
    let raw = ApiClient::new(&server.base).with_token(&a_session.token);
    let relay = raw.get(&format!("/api/dms/{convo}/messages?limit=100")).await.unwrap();
    assert!(relay["messages"].as_array().unwrap().is_empty(), "no DM content on the authenticated relay");

    // Both sides see the same Signal safety number for a device pair.
    let sn_a = alice.safety_number(&a_session.user_id, &bob_peer).await.unwrap();
    let sn_b = bob.safety_number(&b_session.user_id, &alice_peer).await.unwrap();
    assert_eq!(sn_a, sn_b);
    assert_eq!(sn_a.len(), 60);

    // A message filed under a conversation the sender is not part of is dropped by the recipient.
    let (c_session, mut carol, _) = user(&server.base, "carole2ee").await;
    meet(&mut bob, &mut carol).await;
    let _carol_convo = carol.open_dm(&b_session.user_id).await.unwrap();
    // (Bob's phone first catches up: alice's four replies, which went to both of his devices, and
    // the synced copies of the four messages his tablet sent.)
    let caught_up = bob.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap();
    bob.ack_inbox().await.unwrap();
    assert_eq!(caught_up.iter().filter(|m| m.author_id == a_session.user_id).count(), 4);
    assert_eq!(caught_up.iter().filter(|m| m.author_id == skwod_sync::SELF_AUTHOR).count(), 4);
    assert_eq!(caught_up.len(), 8);
    carol.send_dm(&convo, &bob_peer, "injected into alice's thread").await.unwrap();
    assert!(bob.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap().is_empty());
    bob.ack_inbox().await.unwrap();
    assert!(bob.take_dms().is_empty(), "not filed anywhere");
    let _ = c_session;
}

/// Simultaneous initiation: both peers send their first message before either has received the
/// other's. libsignal keeps both sessions and converges; no message is lost in either direction.
#[tokio::test]
async fn simultaneous_first_messages_converge() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "collidea").await;
    let (b_session, mut bob, bob_peer) = user(&server.base, "collideb").await;
    meet(&mut alice, &mut bob).await;
    let convo = alice.open_dm(&b_session.user_id).await.unwrap();

    alice.send_dm(&convo, &bob_peer, "from alice").await.unwrap();
    bob.send_dm(&convo, &alice_peer, "from bob").await.unwrap();
    settle(&mut [&mut alice, &mut bob]).await;
    assert_eq!(texts(alice.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap()), ["from bob"]);
    assert_eq!(texts(bob.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap()), ["from alice"]);
    alice.ack_inbox().await.unwrap();
    bob.ack_inbox().await.unwrap();

    alice.send_dm(&convo, &bob_peer, "alice second").await.unwrap();
    bob.send_dm(&convo, &alice_peer, "bob second").await.unwrap();
    assert_eq!(texts(alice.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap()), ["bob second"]);
    assert_eq!(texts(bob.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap()), ["alice second"]);
}

/// A device that reinstalls (same account, brand-new identity) is noticed: peers get a "safety
/// number changed" notice; a peer who had VERIFIED the old device is blocked from sending until
/// they accept the change.
#[tokio::test]
async fn reinstall_raises_safety_number_change_and_blocks_verified_peers() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "snalice").await;
    let (b_session, mut bob, bob_peer) = user(&server.base, "snbob").await;
    meet(&mut alice, &mut bob).await;
    let convo = alice.open_dm(&b_session.user_id).await.unwrap();
    alice.send_dm(&convo, &bob_peer, "hi").await.unwrap();
    bob.poll_inbox().await.unwrap();
    bob.send_dm(&convo, &alice_peer, "hi back").await.unwrap();
    alice.poll_inbox().await.unwrap();
    let before = alice.safety_number(&a_session.user_id, &bob_peer).await.unwrap();
    // Verification is bound to the number the user compared: anything else is refused. Bob's
    // device has a post-quantum key here, so it is the post-quantum number that verifies, and
    // the classical one is refused.
    // (An older host serves no post-quantum keys: there, with none held, the classical number
    // is the one that verifies.)
    let wrong = "0".repeat(60);
    let before_pq = alice.safety_number_v3(&b_session.user_id).await.unwrap();
    if let Some(before_pq) = &before_pq {
        assert!(matches!(alice.verify_contact_v3(&b_session.user_id, &wrong).await, Err(skwod_sync::EngineError::IdentityChanged(_))));
        assert!(matches!(alice.verify_contact(&b_session.user_id, &before).await, Err(skwod_sync::EngineError::Protocol(_))));
        assert!(!alice.is_verified(&bob_peer));
        alice.verify_contact_v3(&b_session.user_id, before_pq).await.unwrap();
    } else {
        assert!(alice.verify_contact(&b_session.user_id, &wrong).await.is_err());
        alice.verify_contact(&b_session.user_id, &before).await.unwrap();
    }
    assert!(alice.is_verified(&bob_peer));
    // The QR code is directional: bob's code matches on alice's side, her own does not.
    let on_alice = alice.safety_qr(&b_session.user_id).await.unwrap();
    let on_bob = bob.safety_qr(&a_session.user_id).await.unwrap();
    assert_ne!(on_alice, on_bob);
    assert_eq!(alice.check_safety_qr(&b_session.user_id, &on_bob).await.unwrap().as_deref(), Some(before.as_str()));
    assert!(matches!(alice.check_safety_qr(&b_session.user_id, &on_alice).await, Err(skwod_sync::EngineError::IdentityChanged(_))), "own code must not match");
    assert_eq!(alice.check_safety_qr(&b_session.user_id, "skwod://join/x").await.unwrap(), None);
    assert!(alice.take_security_notices().is_empty());

    // Bob moves to a new phone: the old device links it, then removes itself (signed). The new
    // device has its own identity.
    let (mut bob2, bob2_peer) = device(&server.base, &b_session, &mut bob).await;
    bob2.delete_device(&bob_peer.device_id).await.expect("signed removal of the old device");
    assert_ne!(bob2_peer.device_id, bob_peer.device_id);
    // (A reset, by contrast, is not instant without a long-standing PIN: it is put on hold.)
    // (Signed in afresh: the session that registered the old device ended when it was removed.)
    let lost_session = ApiClient::new(&server.base).login("snbob", "password123").await.unwrap();
    let mut lost = Engine::new(ApiClient::new(&server.base).with_token(&lost_session.token));
    assert!(matches!(lost.register_reset(None).await, Err(skwod_sync::EngineError::ResetPending(_))));
    bob2.set_registration_pin(Some("824613"), None).await.expect("device sets a PIN");
    assert!(matches!(lost.register_reset(None).await, Err(skwod_sync::EngineError::PinRequired)), "with a PIN set, a reset without it is a typed error");
    assert!(matches!(lost.register_reset(Some("824613")).await, Err(skwod_sync::EngineError::ResetPending(_))), "a fresh PIN does not skip the hold");
    bob2.refresh_own_devices().await.unwrap(); // vetoes the pending reset
    assert!(bob2.take_security_notices().iter().any(|n| n.kind == "reset_blocked"));

    // Alice only looks now, AFTER the old phone is gone. Its link signature on the new one is
    // genuine — but a device that is absent from the listing vouches for nobody (M5: a host
    // working with whoever holds a discarded device's key could serve exactly this). So the new
    // phone is held and flagged, and nothing is sent to bob until alice decides.
    let err = alice.send_dm(&convo, &bob2_peer, "to the new phone").await.unwrap_err();
    assert!(matches!(err, skwod_sync::EngineError::IdentityChanged(_)), "{err:?}");
    let notices = alice.take_security_notices();
    assert!(notices.iter().any(|n| n.kind == "unverified_contact_device" && n.user_id == b_session.user_id && n.device_id == bob2_peer.device_id), "{notices:?}");
    assert!(!notices.iter().any(|n| n.kind == "new_device"), "{notices:?}");
    assert!(notices.iter().any(|n| n.kind == "identity_changed" && n.user_id == b_session.user_id && n.was_verified), "{notices:?}");
    assert!(!alice.is_verified(&bob2_peer));
    assert_eq!(alice.contact_status(&b_session.user_id), (false, true, 0, 1), "held: no live device, one unvouched");
    // She chooses to continue (and then compares the number again).
    { let shown = alice.accept_fingerprint(&bob2_peer.user_id); alice.accept_identity_change(&bob2_peer, &shown).await.unwrap(); }
    assert_eq!(alice.contact_status(&b_session.user_id), (false, false, 1, 0));
    assert_ne!(alice.safety_number(&a_session.user_id, &bob2_peer).await.unwrap(), before, "one number per account, over its device set");
    // Both sides compute the same account safety number.
    assert_eq!(
        alice.safety_number(&a_session.user_id, &bob2_peer).await.unwrap(),
        bob2.safety_number(&b_session.user_id, &alice_peer).await.unwrap()
    );
    // THE RACE: alice was looking at the OLD number when bob's device set changed. Confirming
    // that number must not mark the new set verified.
    // (Post-quantum keys are held for bob, so the post-quantum number is the one that counts;
    // the classical one is refused even for the new set.)
    let after = alice.safety_number(&a_session.user_id, &bob2_peer).await.unwrap();
    if let Some(before_pq) = &before_pq {
        assert!(matches!(alice.verify_contact_v3(&b_session.user_id, before_pq).await, Err(skwod_sync::EngineError::IdentityChanged(_))));
        assert!(matches!(alice.verify_contact(&b_session.user_id, &after).await, Err(skwod_sync::EngineError::Protocol(_))));
        assert!(!alice.is_verified(&bob2_peer), "a stale number verified the new device set");
        let after_pq = alice.safety_number_v3(&b_session.user_id).await.unwrap().expect("the new phone's post-quantum key, from the host");
        alice.verify_contact_v3(&b_session.user_id, &after_pq).await.unwrap();
    } else {
        assert!(alice.verify_contact(&b_session.user_id, &before).await.is_err(), "a stale number verified the new device set");
        assert!(!alice.is_verified(&bob2_peer), "a stale number verified the new device set");
        alice.verify_contact(&b_session.user_id, &after).await.unwrap();
    }
    assert!(alice.is_verified(&bob2_peer));
    alice.send_dm(&convo, &bob2_peer, "to the new phone").await.unwrap();
    settle(&mut [&mut bob2, &mut alice]).await;
    assert_eq!(texts(bob2.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap()), ["to the new phone"]);
    bob2.ack_inbox().await.unwrap();

    // The directory serves a key for bob's device that is NOT the one alice holds for it (a
    // substitution needs a malicious server; here alice's pin is pointed at another key instead).
    let stranger = skwod_crypto::SignalStore::generate();
    alice.test_force_contact_identity(&bob2_peer, &stranger.identity_key());
    alice.test_drop_session(&bob2_peer);
    let err = alice.send_dm(&convo, &bob2_peer, "should not go out").await.unwrap_err();
    assert!(matches!(err, skwod_sync::EngineError::IdentityChanged(_)), "{err:?}");
    assert!(bob2.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap().is_empty());
    { let shown = alice.accept_fingerprint(&bob2_peer.user_id); alice.accept_identity_change(&bob2_peer, &shown).await.unwrap(); }
    assert!(!alice.is_verified(&bob2_peer), "verification must be redone");
    alice.send_dm(&convo, &bob2_peer, "after accepting").await.unwrap();
    settle(&mut [&mut bob2, &mut alice]).await;
    assert_eq!(texts(bob2.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap()), ["after accepting"]);
}

/// M5 without silent loss, for a contact who was never verified: alice links a new phone and
/// removes the old one; bob, who only looks afterwards, sends to her. The new phone's link is
/// signed by a device that is gone, so it is held — and bob's send is REFUSED with the reason
/// (never `Ok` with nobody reached). He is shown the unvouched device; when he continues,
/// the message goes to the new phone and what it had sent him meanwhile is delivered.
#[tokio::test]
async fn a_message_to_someone_who_replaced_their_phone_is_never_silently_dropped() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "movera").await;
    let (b_session, mut bob, bob_peer) = user(&server.base, "moverb").await;
    meet(&mut alice, &mut bob).await;
    let convo = bob.open_dm(&a_session.user_id).await.unwrap();
    bob.send_dm(&convo, &alice_peer, "before").await.unwrap();
    assert_eq!(texts(alice.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap()), ["before"]);
    alice.ack_inbox().await.unwrap();
    assert!(!bob.is_verified(&alice_peer), "bob never compared a safety number with alice");
    bob.take_security_notices();

    // Alice moves to a new phone: the old one links it, then it removes the old one.
    let (mut alice2, alice2_peer) = device(&server.base, &a_session, &mut alice).await;
    alice2.delete_device(&alice_peer.device_id).await.expect("signed removal of the old phone");

    // Bob sends. Not delivered to nobody with a smile: refused, and he is told why.
    let err = bob.send_dm(&convo, &alice2_peer, "after the move").await.unwrap_err();
    assert!(matches!(&err, skwod_sync::EngineError::IdentityChanged(user) if user == &a_session.user_id), "{err:?}");
    let notices = bob.take_security_notices();
    assert!(notices.iter().any(|n| n.kind == "unverified_contact_device" && n.user_id == a_session.user_id && n.device_id == alice2_peer.device_id), "{notices:?}");
    let status = bob.contact_status(&a_session.user_id);
    assert_eq!((status.2, status.3), (0, 1), "no live device, the new phone held");
    assert!(alice2.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap().is_empty(), "nothing went out");
    alice2.ack_inbox().await.unwrap();
    // Asking again changes nothing by itself.
    assert!(bob.send_dm(&convo, &alice2_peer, "after the move").await.is_err());

    // He continues ("her devices changed — accept"): now it is delivered, to the new phone.
    { let shown = bob.accept_fingerprint(&alice2_peer.user_id); bob.accept_identity_change(&alice2_peer, &shown).await.unwrap(); }
    bob.send_dm(&convo, &alice2_peer, "after the move").await.expect("delivered once accepted");
    settle(&mut [&mut alice2, &mut bob]).await;
    assert_eq!(texts(alice2.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap()), ["after the move"]);
    alice2.ack_inbox().await.unwrap();
    // And the other way round.
    alice2.send_dm(&convo, &bob_peer, "new phone, who dis").await.unwrap();
    settle(&mut [&mut bob, &mut alice2]).await;
    assert_eq!(texts(bob.fetch_inbound_dm(&convo, &alice2_peer, &b_session.user_id).await.unwrap()), ["new phone, who dis"]);
}

/// The stolen-session-token attack: an attacker who holds a valid token (but none of the
/// account's devices) tries to enrol a device so it receives the victim's synced DMs and is
/// treated as "one of mine". The server refuses to register it; and even a device the server
/// DOES list under the account (a malicious server) is ignored by the victim's real devices
/// because no device of theirs vouched for it.
#[tokio::test]
async fn stolen_token_cannot_enrol_a_device() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "victim").await;
    let (b_session, mut bob, bob_peer) = user(&server.base, "victimfriend").await;
    meet(&mut alice, &mut bob).await;
    let convo = alice.open_dm(&b_session.user_id).await.unwrap();

    // 1. Plain registration with the stolen token: refused.
    let mut attacker = Engine::new(ApiClient::new(&server.base).with_token(&a_session.token));
    assert!(matches!(attacker.register().await, Err(skwod_sync::EngineError::LinkRequired)));
    // 2. The attacker files a link request. Alice's device only approves a request matching a
    //    code SHE types from a device SHE holds — the attacker's request never matches.
    let attacker_code = attacker.begin_link().await.unwrap();
    assert_eq!(alice.pending_link_requests().await.unwrap(), 1, "the real device can see something is asking");
    assert!(!alice.approve_link("AAAA-BBBB-CCCC-DDDD").await.unwrap(), "a guessed code matches nothing");
    assert_eq!(attacker.complete_link().await.unwrap(), None);
    // 3. Alice links a REAL second device while the attacker's request is pending: her code picks
    //    out her own device's request, not the attacker's.
    let (mut alice_mac, mac_peer) = device(&server.base, &a_session, &mut alice).await;
    assert_ne!(attacker_code, "", "attacker still waiting");
    assert_eq!(attacker.complete_link().await.unwrap(), None, "attacker was never approved");
    let api = ApiClient::new(&server.base).with_token(&a_session.token);
    let listed = api.get("/api/e2ee/devices").await.unwrap();
    assert_eq!(listed["devices"].as_array().unwrap().len(), 2, "only alice's two real devices exist");

    // 4. DMs: bob → alice reaches both real devices; alice's own sends sync to her mac only.
    bob.send_dm(&convo, &alice_peer, "for alice's eyes").await.unwrap();
    assert_eq!(texts(alice.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap()), ["for alice's eyes"]);
    assert_eq!(texts(alice_mac.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap()), ["for alice's eyes"]);
    alice.send_dm(&convo, &bob_peer, "reply").await.unwrap();
    let synced = alice_mac.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap();
    assert_eq!(synced.len(), 1);
    assert_eq!(synced[0].author_id, skwod_sync::SELF_AUTHOR);
    assert!(alice.is_sibling(&mac_peer.device_id) && alice_mac.is_sibling(&alice_peer.device_id));
    // Alice's first device was told a device was linked.
    assert!(alice.take_security_notices().iter().any(|n| n.kind == "device_linked" && n.device_id == mac_peer.device_id));

    // 5. The attacker tries the other doors a token used to open.
    //    a) Delete the victim's devices: the server wants a signature from a device on the account.
    assert!(api.delete(&format!("/api/e2ee/devices/{}", alice_peer.device_id)).await.is_err());
    assert!(attacker.delete_device(&alice_peer.device_id).await.is_err(), "attacker's key is not on the account");
    //    b) Force a reset: without the PIN it is only a request, on hold for 7 days...
    let err = attacker.register_reset(None).await.unwrap_err();
    assert!(matches!(err, skwod_sync::EngineError::ResetPending(_)), "{err:?}");
    assert_eq!(api.get("/api/e2ee/devices").await.unwrap()["devices"].as_array().unwrap().len(), 2, "nothing was wiped");
    //    ...and the victim's device, on its next sync, vetoes it and tells the user.
    alice.refresh_own_devices().await.unwrap();
    assert!(alice.take_security_notices().iter().any(|n| n.kind == "reset_blocked"));
    assert!(api.get("/api/e2ee/devices").await.unwrap()["reset_completes_at"].is_null(), "request cancelled");
    //    Alice keeps working, and can remove a device of her own with a signed request.
    alice.send_dm(&convo, &bob_peer, "still here").await.unwrap();
    alice.delete_device(&mac_peer.device_id).await.expect("signed delete");
    assert_eq!(api.get("/api/e2ee/devices").await.unwrap()["devices"].as_array().unwrap().len(), 1);
}

/// A third device learns about the device that was linked BEFORE its own linker (whose row
/// carries no signature it could check on its own) from its linker, and all three fan out to
/// each other.
#[tokio::test]
async fn three_devices_form_one_verified_sibling_set() {
    let Some(server) = start_server().await else { return };
    let (session, mut phone, phone_peer) = user(&server.base, "triple").await;
    let (mut mac, mac_peer) = device(&server.base, &session, &mut phone).await;
    // The tablet is linked by the MAC, not by the phone.
    let (mut tablet, tablet_peer) = device(&server.base, &session, &mut mac).await;
    // (Sibling sessions are proven first: a challenge one way, the proof back.)
    for _ in 0..3 {
        phone.poll_inbox().await.unwrap();
        mac.poll_inbox().await.unwrap();
        tablet.poll_inbox().await.unwrap();
    }
    for (name, engine, others) in [
        ("phone", &phone, [&mac_peer, &tablet_peer]),
        ("mac", &mac, [&phone_peer, &tablet_peer]),
        ("tablet", &tablet, [&phone_peer, &mac_peer]),
    ] {
        for o in others {
            assert!(engine.is_sibling(&o.device_id), "{name} should have verified {}", o.device_id);
        }
    }
    // A solo server created on the phone becomes readable on the tablet via sibling provisioning.
    let space = phone.create_space("Mine", "general").await.unwrap();
    tablet.request_provision(&space.server_id, &phone_peer).await.unwrap();
    assert_eq!(phone.process_control_inbox(&session.user_id).await.unwrap(), 1);
    phone.ack_inbox().await.unwrap();
    tablet.poll_inbox().await.unwrap();
    let channels = tablet.list_channels(&space.server_id).await.unwrap();
    // (Not `channels[0]`: the space's channels are created in the same millisecond and tie.)
    assert!(channels.iter().any(|c| c.name.as_deref() == Some("general")), "the tablet reads channel names");
    phone.send_channel_message(&space.channel_id, "note to self").await.unwrap();
    assert_eq!(texts(tablet.fetch_channel_messages(&space.channel_id, &session.user_id).await.unwrap()), ["note to self"]);
    assert_eq!(texts(mac.fetch_channel_messages(&space.channel_id, &session.user_id).await.unwrap()), ["note to self"]);
}

/// Channels over a real server: the owner's sender key reaches every device of every member in
/// one membership sync, and members read each other.
#[tokio::test]
async fn group_sender_key_exchange() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, _) = user(&server.base, "groupa").await;
    let (b_session, mut bob, _) = user(&server.base, "groupb").await;
    let (mut bob_mac, _) = device(&server.base, &b_session, &mut bob).await;

    let space = alice.create_space("space", "general").await.unwrap();
    let channel = space.channel_id.clone();
    assert!(!bob.join_space(&space.invite_code, &space.space_key_hex, &channel).await.unwrap().pending);
    // The server listing bob is not enough: alice (the owner) lets him in, which signs it.
    alice.approve_member(&space.server_id, &b_session.user_id).await.unwrap();

    // ONE sync hands alice's key to both of bob's devices (the old code reached one per user).
    assert!(!alice.sync_channel_membership(&channel, &space.server_id, &a_session.user_id).await.unwrap());
    alice.send_channel_message(&channel, "gm everyone").await.unwrap();
    alice.send_channel_message(&channel, "second").await.unwrap();
    settle(&mut [&mut bob, &mut bob_mac, &mut alice]).await;
    for (who, engine) in [("bob phone", &mut bob), ("bob mac", &mut bob_mac)] {
        engine.sync_channel_membership(&channel, &space.server_id, &b_session.user_id).await.unwrap();
        let got = texts(engine.fetch_channel_messages(&channel, &b_session.user_id).await.unwrap());
        engine.ack_inbox().await.unwrap();
        assert_eq!(got, ["gm everyone", "second"], "{who}");
    }
    // Bob's phone posts; alice AND bob's own other device read it.
    bob.send_channel_message(&channel, "hi from the phone").await.unwrap();
    assert_eq!(texts(alice.fetch_channel_messages(&channel, &a_session.user_id).await.unwrap()), ["hi from the phone"]);
    let mac_sees = texts(bob_mac.fetch_channel_messages(&channel, &b_session.user_id).await.unwrap());
    assert_eq!(mac_sees, ["hi from the phone"], "sibling device reads its own account's message");
    // Re-fetching yields nothing new (already-consumed sender-key messages are rejected as replays).
    alice.ack_inbox().await.unwrap();
    assert!(alice.fetch_channel_messages(&channel, &a_session.user_id).await.unwrap().is_empty());
}

/// Membership removal rotates the channel sender key: after the owner kicks Bob, the next send
/// mints a fresh key that reaches EVERY device of every remaining member — and no device of Bob's.
/// Bob keeps his old key but cannot decrypt anything sent after the kick, and the owner refuses to
/// hand him the new one.
#[tokio::test]
async fn kicked_member_cannot_decrypt_after_sender_key_rotation() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "rotalice").await;
    let (b_session, mut bob, bob_peer) = user(&server.base, "rotbob").await;
    let (mut bob_mac, _) = device(&server.base, &b_session, &mut bob).await;
    let (c_session, mut carol, carol_peer) = user(&server.base, "rotcarol").await;
    let (mut carol_mac, _) = device(&server.base, &c_session, &mut carol).await;

    let space = alice.create_space("space", "general").await.unwrap();
    let channel = space.channel_id.clone();
    let scope = format!("channel:{channel}");
    assert!(!bob.join_space(&space.invite_code, &space.space_key_hex, &channel).await.unwrap().pending);
    let carol_code = alice.invite_to_space(&space.server_id, "token", None).await.unwrap();
    assert!(!carol.join_space(&carol_code, &space.space_key_hex, &channel).await.unwrap().pending);
    for joiner in [&b_session.user_id, &c_session.user_id] {
        alice.approve_member(&space.server_id, joiner).await.unwrap();
    }

    // The device id passed to share_group_key is only a hint: every device of the member is keyed.
    alice.share_group_key(&channel, &bob_peer).await.unwrap();
    alice.share_group_key(&channel, &carol_peer).await.unwrap();
    alice.send_channel_message(&channel, "before kick").await.unwrap();
    for (who, engine, me) in [
        ("bob", &mut bob, &b_session.user_id),
        ("bob mac", &mut bob_mac, &b_session.user_id),
        ("carol", &mut carol, &c_session.user_id),
        ("carol mac", &mut carol_mac, &c_session.user_id),
    ] {
        assert_eq!(texts(engine.fetch_channel_messages(&channel, me).await.unwrap()), ["before kick"], "{who}");
        engine.ack_inbox().await.unwrap();
    }

    // Kick Bob through the REST API (as the owner).
    let owner_api = ApiClient::new(&server.base).with_token(&a_session.token);
    owner_api.delete(&format!("/api/servers/{}/members/{}", space.server_id, b_session.user_id)).await.unwrap();

    // Alice's next send notices Bob's devices are gone, rotates, and redistributes — to BOTH of
    // Carol's devices (the pre-libsignal code re-keyed only one device per user).
    let after_id = alice.send_channel_message(&channel, "after kick").await.unwrap();
    assert!(!alice.group_key_stale(&scope));
    for (who, engine) in [("carol", &mut carol), ("carol mac", &mut carol_mac)] {
        assert_eq!(texts(engine.fetch_channel_messages(&channel, &c_session.user_id).await.unwrap()), ["after kick"], "{who}");
        engine.ack_inbox().await.unwrap();
    }

    // Neither of Bob's devices got a replacement key, and their retained old key cannot open the
    // new message.
    let msgs = owner_api.channel_messages(&channel, i64::MAX, 50).await.unwrap();
    let after = msgs.iter().find(|m| m["message_id"].as_str() == Some(after_id.as_str())).unwrap();
    let ct = B64.decode(after["ciphertext"].as_str().unwrap()).unwrap();
    for (who, engine) in [("bob", &mut bob), ("bob mac", &mut bob_mac)] {
        engine.poll_inbox().await.unwrap();
        assert!(engine.group_decrypt(&scope, &alice_peer, &ct).is_err(), "{who}: removed member decrypted post-removal ciphertext");
    }
    // Carol decrypting the same bytes again is a rejected replay.
    assert!(carol.group_decrypt(&scope, &alice_peer, &ct).is_err());

    // And the owner refuses to share the current key with a non-member.
    assert!(alice.share_group_key(&channel, &bob_peer).await.is_err());
}

/// Set one channel permission override through the REST API (as the owner).
async fn override_read(owner: &ApiClient, channel: &str, target: serde_json::Value, allow: bool) {
    let read = 128; // READ_MESSAGES
    let mut body = target;
    body["allow"] = serde_json::json!(if allow { read } else { 0 });
    body["deny"] = serde_json::json!(if allow { 0 } else { read });
    owner.put(&format!("/api/channels/{channel}/overrides"), body).await.unwrap();
}

/// A private channel's sender key goes to its READERS only. Carol is an approved member who
/// reads the public channel, but may not read the private one: she is never handed its key and
/// cannot open its ciphertext. Bob, let in by a user override, reads it — until his access is
/// taken away, which rotates the key on the owner's next send; given access again, he gets the
/// key current then, which does not open what was sent while he was out. (The retry gate for a
/// non-reader is covered by `a_retry_request_is_answered_only_for_a_current_reader`.)
#[tokio::test]
async fn private_channel_key_reaches_only_its_readers() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "privalice").await;
    let (b_session, mut bob, _) = user(&server.base, "privbob").await;
    let (mut bob_mac, _) = device(&server.base, &b_session, &mut bob).await;
    let (c_session, mut carol, _) = user(&server.base, "privcarol").await;

    let space = alice.create_space("space", "general").await.unwrap();
    let general = space.channel_id.clone();
    assert!(!bob.join_space(&space.invite_code, &space.space_key_hex, &general).await.unwrap().pending);
    let carol_code = alice.invite_to_space(&space.server_id, "token", None).await.unwrap();
    assert!(!carol.join_space(&carol_code, &space.space_key_hex, &general).await.unwrap().pending);
    for joiner in [&b_session.user_id, &c_session.user_id] {
        alice.approve_member(&space.server_id, joiner).await.unwrap();
    }

    // The private channel: @everyone may not read it, bob may.
    let owner_api = ApiClient::new(&server.base).with_token(&a_session.token);
    let secret = alice.create_channel(&space.server_id, "secret").await.unwrap();
    let roles = owner_api.get(&format!("/api/servers/{}/roles", space.server_id)).await.unwrap();
    let everyone = roles["roles"].as_array().unwrap().iter().find(|r| r["is_default"] == true).unwrap()["role_id"].as_str().unwrap().to_string();
    override_read(&owner_api, &secret, serde_json::json!({ "role_id": everyone }), false).await;
    override_read(&owner_api, &secret, serde_json::json!({ "user_id": b_session.user_id }), true).await;

    // The public channel is as before: carol is an accepted member and reads it.
    alice.send_channel_message(&general, "hello all").await.unwrap();
    assert_eq!(texts(carol.fetch_channel_messages(&general, &c_session.user_id).await.unwrap()), ["hello all"]);
    carol.ack_inbox().await.unwrap();

    // The host's scoped answer names bob's devices and alice's, never carol's.
    let scoped = owner_api.get(&format!("/api/e2ee/member-devices?server_id={}&channel_id={secret}", space.server_id)).await.unwrap();
    assert_eq!(scoped["channel_id"], secret.as_str());
    let listed: Vec<&str> = scoped["devices"].as_array().unwrap().iter().map(|d| d["user_id"].as_str().unwrap()).collect();
    assert!(listed.contains(&b_session.user_id.as_str()) && !listed.contains(&c_session.user_id.as_str()), "{listed:?}");

    let secret_scope = format!("channel:{secret}");
    let first = alice.send_channel_message(&secret, "for readers").await.unwrap();
    let ct = |msgs: &[serde_json::Value], id: &str| {
        B64.decode(msgs.iter().find(|m| m["message_id"].as_str() == Some(id)).unwrap()["ciphertext"].as_str().unwrap()).unwrap()
    };
    let msgs = owner_api.channel_messages(&secret, i64::MAX, 50).await.unwrap();
    let first_ct = ct(&msgs, &first);
    // Carol got no sender key for the private channel: the ciphertext (served to her here by
    // a host that does not enforce its own rule) does not open.
    carol.poll_inbox().await.unwrap();
    assert!(carol.group_decrypt(&secret_scope, &alice_peer, &first_ct).is_err(), "a non-reader held the private channel's key");
    for (who, engine) in [("bob", &mut bob), ("bob mac", &mut bob_mac)] {
        assert_eq!(texts(engine.fetch_channel_messages(&secret, &b_session.user_id).await.unwrap()), ["for readers"], "{who}");
        engine.ack_inbox().await.unwrap();
    }

    // Bob loses access. The owner's next send rotates, and bob's devices get nothing new.
    override_read(&owner_api, &secret, serde_json::json!({ "user_id": b_session.user_id }), false).await;
    let hidden = alice.send_channel_message(&secret, "while bob is out").await.unwrap();
    let msgs = owner_api.channel_messages(&secret, i64::MAX, 50).await.unwrap();
    let hidden_ct = ct(&msgs, &hidden);
    for (who, engine) in [("bob", &mut bob), ("bob mac", &mut bob_mac)] {
        engine.poll_inbox().await.unwrap();
        assert!(engine.group_decrypt(&secret_scope, &alice_peer, &hidden_ct).is_err(), "{who}: decrypted after losing read access");
    }
    // He stays a member: the public channel still reaches him.
    alice.send_channel_message(&general, "still here").await.unwrap();
    assert_eq!(texts(bob.fetch_channel_messages(&general, &b_session.user_id).await.unwrap()), ["hello all", "still here"]);
    bob.ack_inbox().await.unwrap();

    // Access again: the next send hands him the CURRENT key.
    override_read(&owner_api, &secret, serde_json::json!({ "user_id": b_session.user_id }), true).await;
    alice.send_channel_message(&secret, "welcome back").await.unwrap();
    // (Bob's app keys the channel too, which is also how it comes to know alice's devices.)
    bob.sync_channel_membership(&secret, &space.server_id, &b_session.user_id).await.unwrap();
    let got = bob.fetch_channel_messages(&secret, &b_session.user_id).await.unwrap();
    let readable: Vec<String> = got.iter().filter(|m| !m.undecryptable).map(|m| m.text.clone()).collect();
    assert_eq!(readable, ["welcome back"]);
    // The key he was handed starts after the message from his time out: that one stays shut.
    assert!(bob.group_decrypt(&secret_scope, &alice_peer, &hidden_ct).is_err(), "the new key opened a message from before it was handed over");
    // Nor does anything else hand it to him.
    alice.poll_inbox().await.unwrap();
    bob.poll_inbox().await.unwrap();
    assert!(!bob.take_resent().iter().any(|m| m.message_id == hidden));
    // Carol never gets anything either.
    carol.poll_inbox().await.unwrap();
    assert!(carol.group_decrypt(&secret_scope, &alice_peer, &hidden_ct).is_err());
}

/// "Who can access this channel" end to end (next version), through the engine's own
/// `set_channel_access`: made private to bob, carol (a member, not chosen) gets no key; the
/// overrides read back as the selection; taking bob out rotates the key on the next send so he
/// gets nothing new; opening it to everyone again lets carol in from then on. A plain member
/// can neither read the access nor change it.
#[tokio::test]
async fn channel_access_switch_scopes_the_key() {
    use skwod_sync::ChannelAccessMode;
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "accalice").await;
    let (b_session, mut bob, _) = user(&server.base, "accbob").await;
    let (c_session, mut carol, _) = user(&server.base, "acccarol").await;
    let space = alice.create_space("space", "general").await.unwrap();
    let general = space.channel_id.clone();
    assert!(!bob.join_space(&space.invite_code, &space.space_key_hex, &general).await.unwrap().pending);
    let carol_code = alice.invite_to_space(&space.server_id, "token", None).await.unwrap();
    assert!(!carol.join_space(&carol_code, &space.space_key_hex, &general).await.unwrap().pending);
    for joiner in [&b_session.user_id, &c_session.user_id] {
        alice.approve_member(&space.server_id, joiner).await.unwrap();
    }
    let owner_api = ApiClient::new(&server.base).with_token(&a_session.token);
    let room = alice.create_channel(&space.server_id, "room").await.unwrap();
    let scope = format!("channel:{room}");
    assert_eq!(alice.channel_access(&room).await.unwrap().0, ChannelAccessMode::Everyone);

    let only_bob = ChannelAccessMode::Selected { role_ids: vec![], user_ids: vec![b_session.user_id.clone()] };
    alice.set_channel_access(&room, &only_bob).await.unwrap();
    assert_eq!(alice.channel_access(&room).await.unwrap().0, only_bob);
    assert_eq!(alice.restricted_channels(&space.server_id).await.unwrap(), vec![room.clone()]);
    // Never a Send allow on @everyone, by the convenience call or the raw one.
    let roles = owner_api.get(&format!("/api/servers/{}/roles", space.server_id)).await.unwrap();
    let everyone = roles["roles"].as_array().unwrap().iter().find(|r| r["is_default"] == true).unwrap()["role_id"].as_str().unwrap().to_string();
    assert!(alice.channel_overrides(&room).await.unwrap().iter().all(|o| o.role_id.as_deref() != Some(everyone.as_str()) || o.allow & 64 == 0));
    assert!(alice.set_channel_override(&room, Some(&everyone), None, 64, 128).await.is_err());

    // Carol, a member who wasn't chosen, can't read the access or change it.
    assert!(carol.channel_access(&room).await.is_err());
    assert!(carol.set_channel_access(&room, &ChannelAccessMode::Everyone).await.is_err());
    assert!(carol.set_channel_override(&room, None, Some(&c_session.user_id), 128, 0).await.is_err());

    let ct = |msgs: &[serde_json::Value], id: &str| {
        B64.decode(msgs.iter().find(|m| m["message_id"].as_str() == Some(id)).unwrap()["ciphertext"].as_str().unwrap()).unwrap()
    };
    let first = alice.send_channel_message(&room, "just us").await.unwrap();
    let first_ct = ct(&owner_api.channel_messages(&room, i64::MAX, 50).await.unwrap(), &first);
    carol.poll_inbox().await.unwrap();
    assert!(carol.group_decrypt(&scope, &alice_peer, &first_ct).is_err(), "a member who wasn't chosen held the key");
    // Nor will the owner hand it to her on request.
    let carol_peer = PeerId { user_id: c_session.user_id.clone(), device_id: String::new() };
    assert!(alice.share_group_key(&room, &carol_peer).await.is_err(), "share_group_key to a non-reader");
    // Someone let into the skwod after the channel went private gets no key for it either.
    let (d_session, mut dave, _) = user(&server.base, "accdave").await;
    let dave_code = alice.invite_to_space(&space.server_id, "token", None).await.unwrap();
    assert!(!dave.join_space(&dave_code, &space.space_key_hex, &general).await.unwrap().pending);
    alice.approve_member(&space.server_id, &d_session.user_id).await.unwrap();
    alice.provision_member(&space.server_id, &PeerId { user_id: d_session.user_id.clone(), device_id: String::new() }).await.unwrap();
    let later = alice.send_channel_message(&room, "after dave joined").await.unwrap();
    let later_ct = ct(&owner_api.channel_messages(&room, i64::MAX, 50).await.unwrap(), &later);
    dave.poll_inbox().await.unwrap();
    assert!(dave.group_decrypt(&scope, &alice_peer, &later_ct).is_err(), "a member who joined later held the private channel's key");
    assert!(!dave.list_channels(&space.server_id).await.unwrap().iter().any(|c| c.channel_id == room), "listed to a non-reader");
    assert_eq!(texts(bob.fetch_channel_messages(&room, &b_session.user_id).await.unwrap()), ["just us", "after dave joined"]);
    bob.ack_inbox().await.unwrap();

    // Bob is taken out: the next send rotates and he gets nothing new.
    let nobody = ChannelAccessMode::Selected { role_ids: vec![], user_ids: vec![] };
    alice.set_channel_access(&room, &nobody).await.unwrap();
    assert_eq!(alice.channel_access(&room).await.unwrap().0, nobody);
    let hidden = alice.send_channel_message(&room, "bob is out").await.unwrap();
    let hidden_ct = ct(&owner_api.channel_messages(&room, i64::MAX, 50).await.unwrap(), &hidden);
    bob.poll_inbox().await.unwrap();
    assert!(bob.group_decrypt(&scope, &alice_peer, &hidden_ct).is_err(), "a removed reader decrypted a new message");

    // Open to everyone again: carol is keyed from the next send on, not before.
    alice.set_channel_access(&room, &ChannelAccessMode::Everyone).await.unwrap();
    assert_eq!(alice.channel_access(&room).await.unwrap().0, ChannelAccessMode::Everyone);
    assert!(alice.restricted_channels(&space.server_id).await.unwrap().is_empty());
    assert!(alice.channel_overrides(&room).await.unwrap().is_empty(), "opening removes what it added");
    alice.send_channel_message(&room, "open again").await.unwrap();
    settle(&mut [&mut carol, &mut alice]).await;
    carol.sync_channel_membership(&room, &space.server_id, &c_session.user_id).await.unwrap();
    let got = carol.fetch_channel_messages(&room, &c_session.user_id).await.unwrap();
    let readable: Vec<String> = got.iter().filter(|m| !m.undecryptable).map(|m| m.text.clone()).collect();
    assert_eq!(readable, ["open again"]);
    assert!(carol.group_decrypt(&scope, &alice_peer, &hidden_ct).is_err());
}

/// The skwod's voice room is found, never doubled: a skwod with none gets one made (here by a
/// member who may manage channels, as before); once it is private, that member — kept out of it
/// — starting a call gets the host's "no access" answer, and no second, open room is made. A
/// plain member kept out gets the same answer.
#[tokio::test]
async fn a_kept_out_manager_does_not_open_a_second_voice_room() {
    use skwod_sync::ChannelAccessMode;
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, _) = user(&server.base, "vralice").await;
    let (b_session, mut bob, _) = user(&server.base, "vrbob").await;
    let (_c_session, mut carol, _) = user(&server.base, "vrcarol").await;
    let space = alice.create_space("space", "general").await.unwrap();
    for joiner in [&mut bob, &mut carol] {
        let code = alice.invite_to_space(&space.server_id, "token", None).await.unwrap();
        assert!(!joiner.join_space(&code, &space.space_key_hex, &space.channel_id).await.unwrap().pending);
    }
    let owner_api = ApiClient::new(&server.base).with_token(&a_session.token);
    // Bob may manage channels (not an administrator).
    let role = owner_api
        .post(&format!("/api/servers/{}/roles", space.server_id), serde_json::json!({ "name_ciphertext": "cg==", "permissions": 1 | 64 | 128 | 256 | 512 | 2048 | 4096, "position": 1 }))
        .await
        .unwrap();
    let role = role["role_id"].as_str().unwrap().to_string();
    owner_api.put(&format!("/api/servers/{}/members/{}/roles/{role}", space.server_id, b_session.user_id), serde_json::json!({})).await.unwrap();
    let voice_rooms = || async {
        let list = owner_api.get(&format!("/api/servers/{}/channels", space.server_id)).await.unwrap();
        list["channels"].as_array().unwrap().iter().filter(|c| c["type"] == "voice").map(|c| c["channel_id"].as_str().unwrap().to_string()).collect::<Vec<_>>()
    };

    // No voice channel yet: made, as before (by the manager), and found again.
    assert!(voice_rooms().await.is_empty());
    let room = bob.ensure_voice_channel(&space.server_id, "General").await.unwrap();
    assert_eq!(voice_rooms().await, vec![room.clone()]);
    assert_eq!(alice.ensure_voice_channel(&space.server_id, "General").await.unwrap(), room);

    // Private to nobody chosen: bob and carol are kept out.
    alice.set_channel_access(&room, &ChannelAccessMode::Selected { role_ids: vec![], user_ids: vec![] }).await.unwrap();
    for (who, engine) in [("manager", &mut bob), ("member", &mut carol)] {
        match engine.ensure_voice_channel(&space.server_id, "General").await {
            Err(skwod_sync::EngineError::Client(skwod_sync::ClientError::Status { status: 403, .. })) => {}
            other => panic!("{who}: expected no access, got {other:?}"),
        }
    }
    assert_eq!(voice_rooms().await, vec![room.clone()], "a second voice room was opened");
    // The owner still finds the one room.
    assert_eq!(alice.ensure_voice_channel(&space.server_id, "General").await.unwrap(), room);
}

/// The code-only auto-discover flow: a friend joins with ONLY an invite code (no copied space
/// key, no channel id). After the host approves, the host provisions them over sealed sessions,
/// and the friend can then see every channel name and read the host's messages.
#[tokio::test]
async fn join_by_code_then_auto_provision_reveals_all_channels() {
    let Some(server) = start_server().await else { return };
    let (_host_session, mut host, _) = user(&server.base, "provhost").await;
    let space = host.create_space("Weekend Crew", "general").await.unwrap();
    // Host mints an approval-gated code invite (our secure default).
    let code = host.invite_to_space(&space.server_id, "code", None).await.unwrap();

    // Friend joins with ONLY the code — no space key, no channel id.
    let (friend_session, mut friend, friend_peer) = user(&server.base, "provfriend").await;
    let outcome = friend.join_by_code(&code).await.unwrap();
    assert!(outcome.pending, "a code invite lands in the approval queue");
    assert_eq!(outcome.server_id, space.server_id);

    // Host approves, then provisions the friend (space key + channel sender keys, sealed).
    host.approve_join_request(&space.server_id, &friend_session.user_id).await.unwrap();
    host.provision_member(&space.server_id, &friend_peer).await.unwrap();

    // The friend's inbox sync silently installs the space key and the channel sender key.
    friend.poll_inbox().await.unwrap();
    assert!(friend.take_dms().is_empty(), "control traffic is never surfaced as chat");

    // Now the friend discovers the whole server: channel list with the DECRYPTED name.
    let channels = friend.list_channels(&space.server_id).await.unwrap();
    let general = channels.iter().find(|c| c.channel_id == space.channel_id).expect("general present");
    assert_eq!(general.name.as_deref(), Some("general"), "channel name decrypted with the relayed key");

    // And the friend can read a message the host posts to that channel.
    host.send_channel_message(&space.channel_id, "welcome to the crew!").await.unwrap();
    let msgs = friend.fetch_channel_messages(&space.channel_id, &friend_session.user_id).await.unwrap();
    assert!(msgs.iter().any(|m| m.text == "welcome to the crew!"), "friend reads the host's channel message");
}

/// Token/username auto-join has no approval step, so the member asks to be provisioned and the host
/// fulfills it on its next inbox sync — then the member auto-discovers the server just the same.
#[tokio::test]
async fn token_join_requests_provision_and_host_inbox_sync_fulfills() {
    let Some(server) = start_server().await else { return };
    let (host_session, mut host, host_peer) = user(&server.base, "tokhost").await;
    let space = host.create_space("Token Crew", "general").await.unwrap();
    // A one-time auto-join token (host pre-vouches).
    let token = host.invite_to_space(&space.server_id, "token", None).await.unwrap();

    let (friend_session, mut friend, _) = user(&server.base, "tokfriend").await;
    // Friend joins by code — auto-approved (not pending) — and learns the host identity.
    let outcome = friend.join_by_code(&token).await.unwrap();
    assert!(!outcome.pending, "a token invite auto-joins");
    assert_eq!(outcome.host_user_id.as_deref(), Some(host_session.user_id.as_str()));
    assert_eq!(outcome.host_device_id.as_deref(), Some(host_peer.device_id.as_str()));

    // With no approval step, the friend asks the host to provision them.
    friend.request_provision(&space.server_id, &host_peer).await.unwrap();

    // The host's inbox sync sees the request — but a request is not an approval: nothing is signed
    // or sent on the server's say-so. It surfaces as a join request for the owner.
    let provisioned = host.process_control_inbox(&host_session.user_id).await.unwrap();
    host.ack_inbox().await.unwrap();
    assert_eq!(provisioned, 0, "a provision request alone provisions nobody");
    let notices = host.take_security_notices();
    assert!(notices.iter().any(|n| n.kind == "join_request" && n.user_id == friend_session.user_id && n.device_id == space.server_id), "{notices:?}");
    assert_eq!(host.held_members(&space.server_id), std::slice::from_ref(&friend_session.user_id));
    // The owner taps "Let in": that signs the approval, and provisioning follows.
    host.approve_member(&space.server_id, &friend_session.user_id).await.unwrap();
    host.provision_member(&space.server_id, &PeerId { user_id: friend_session.user_id.clone(), device_id: String::new() }).await.unwrap();
    assert!(host.held_members(&space.server_id).is_empty());

    // Friend receives the bundle and discovers the server, no key pasted.
    friend.poll_inbox().await.unwrap();
    let channels = friend.list_channels(&space.server_id).await.unwrap();
    let general = channels.iter().find(|c| c.channel_id == space.channel_id).expect("general present");
    assert_eq!(general.name.as_deref(), Some("general"), "token-joiner sees the decrypted channel name");
}

/// Security guard: a still-pending (unapproved) code-joiner who asks to be provisioned is NOT handed
/// the keys by the host's inbox sync — the approval gate holds even against a forged provision request.
#[tokio::test]
async fn pending_requester_is_not_provisioned_by_inbox_sync() {
    let Some(server) = start_server().await else { return };
    let (host_session, mut host, _) = user(&server.base, "guardhost").await;
    let space = host.create_space("Guarded", "general").await.unwrap();
    let code = host.invite_to_space(&space.server_id, "code", None).await.unwrap();

    let (_s, mut intruder, _) = user(&server.base, "guardintruder").await;
    // Intruder joins via a code (goes pending), then tries to force provisioning by requesting it.
    let outcome = intruder.join_by_code(&code).await.unwrap();
    assert!(outcome.pending, "code join is pending approval");
    let host_peer = PeerId { user_id: outcome.host_user_id.unwrap(), device_id: outcome.host_device_id.unwrap() };
    // Build 45: the server no longer hands a pending account the host's devices at all, so
    // the request cannot even be addressed. (That a request which DOES arrive from someone
    // not yet accepted is held is covered by the engine's own tests.)
    assert!(intruder.request_provision(&space.server_id, &host_peer).await.is_err(), "a pending account cannot reach the host's key directory");

    // The host processes its inbox — but must NOT provision a non-member.
    let provisioned = host.process_control_inbox(&host_session.user_id).await.unwrap();
    assert_eq!(provisioned, 0, "a pending (unapproved) requester is never provisioned");
    // Nothing reached the intruder: no space key, so the server's name stays opaque to them.
    intruder.poll_inbox().await.unwrap();
    assert!(matches!(intruder.server_name(&space.server_id).await, Ok(None) | Err(_)));
}

/// A total stranger (no shared server, no DM, no pending join) cannot obtain another account's
/// prekey bundle or device list through the engine at all.
#[tokio::test]
async fn strangers_cannot_start_sessions() {
    let Some(server) = start_server().await else { return };
    let (_a, mut alice, _) = user(&server.base, "strangera").await;
    let (_b, _bob, bob_peer) = user(&server.base, "strangerb").await;
    let err = alice.send_dm("no-such-conversation", &bob_peer, "hello?").await.unwrap_err();
    assert!(format!("{err}").contains("403"), "{err}");
    assert!(alice.safety_number("x", &bob_peer).await.is_err());
}

/// User-safety tooling end to end: a ban survives fresh invites (unlike a kick) until lifted, and
/// a block makes the server refuse DM traffic between the pair — all through the engine's client
/// API, against a real server, with content staying E2EE throughout.
#[tokio::test]
async fn bans_and_blocks_enforced_end_to_end() {
    let Some(server) = start_server().await else { return };

    // Host creates a space; Mallory joins via the auto-join token invite.
    let host_api = ApiClient::new(&server.base);
    let host_session = host_api.signup("safetyhost", "password123").await.unwrap();
    let mut host = Engine::new(host_api.with_token(&host_session.token));
    let host_device = host.register().await.unwrap();
    let space = host.create_space("Moderated Crew", "general").await.unwrap();

    let mal_api = ApiClient::new(&server.base);
    let mal_session = mal_api.signup("safetymallory", "password123").await.unwrap();
    let mut mallory = Engine::new(mal_api.with_token(&mal_session.token));
    let mal_device = mallory.register().await.unwrap();
    let outcome = mallory.join_space(&space.invite_code, &space.space_key_hex, &space.channel_id).await.unwrap();
    assert!(!outcome.pending, "token invite auto-joins");

    // Ban: Mallory is evicted AND a brand-new, valid invite no longer readmits them.
    host.ban_member(&space.server_id, &mal_session.user_id, Some("spam")).await.unwrap();
    let fresh = host.invite_to_space(&space.server_id, "token", None).await.unwrap();
    assert!(
        mallory.join_space(&fresh, &space.space_key_hex, &space.channel_id).await.is_err(),
        "banned user can't rejoin with any invite"
    );
    let bans = host.list_bans(&space.server_id).await.unwrap();
    assert!(bans.iter().any(|(uid, _, reason)| uid == &mal_session.user_id && reason.as_deref() == Some("spam")));

    // Unban → a fresh invite works again.
    host.unban_member(&space.server_id, &mal_session.user_id).await.unwrap();
    let fresh = host.invite_to_space(&space.server_id, "token", None).await.unwrap();
    assert!(!mallory.join_space(&fresh, &space.space_key_hex, &space.channel_id).await.unwrap().pending);

    // Blocks: an established E2EE DM goes quiet at the relay once the host blocks Mallory.
    let host_peer = PeerId { user_id: host_session.user_id.clone(), device_id: host_device };
    let mal_peer = PeerId { user_id: mal_session.user_id.clone(), device_id: mal_device };
    let convo = mallory.open_dm(&host_session.user_id).await.unwrap();
    mallory.send_dm(&convo, &host_peer, "hello before the block").await.unwrap();

    host.block_user(&mal_session.user_id).await.unwrap();
    assert!(
        mallory.send_dm(&convo, &host_peer, "are you ignoring me").await.is_err(),
        "server refuses a blocked sender's DM"
    );
    let blocks = host.list_blocks().await.unwrap();
    assert!(blocks.iter().any(|(uid, name)| uid == &mal_session.user_id && name == "safetymallory"));

    // Unblock → the pair can talk again (host replies to prove both directions flow).
    host.unblock_user(&mal_session.user_id).await.unwrap();
    mallory.send_dm(&convo, &host_peer, "back on speaking terms").await.unwrap();
    host.send_dm(&convo, &mal_peer, "welcome back").await.unwrap();
}

/// Clearing a channel (and a whole server) hard-deletes the content but leaves the server, its
/// channels, and every membership intact — and a plain member can't do it.
#[tokio::test]
async fn clear_channel_and_server_keep_members_and_channels() {
    let Some(server) = start_server().await else { return };

    // Host creates a space + a second channel and posts to both.
    let host_api = ApiClient::new(&server.base);
    let host_session = host_api.signup("clearhost", "password123").await.unwrap();
    let mut host = Engine::new(host_api.with_token(&host_session.token));
    host.register().await.unwrap();
    let space = host.create_space("Clear Crew", "general").await.unwrap();
    let off_topic = host.create_channel(&space.server_id, "off-topic").await.unwrap();

    // A friend token-joins so we can assert membership survives the clears.
    let friend_api = ApiClient::new(&server.base);
    let friend_session = friend_api.signup("clearfriend", "password123").await.unwrap();
    let mut friend = Engine::new(friend_api.with_token(&friend_session.token));
    friend.register().await.unwrap();
    let token = host.invite_to_space(&space.server_id, "token", None).await.unwrap();
    assert!(!friend.join_by_code(&token).await.unwrap().pending, "token invite auto-joins");

    for i in 0..5 {
        host.send_channel_message(&space.channel_id, &format!("general {i}")).await.unwrap();
    }
    for i in 0..3 {
        host.send_channel_message(&off_topic, &format!("off {i}")).await.unwrap();
    }
    let raw = ApiClient::new(&server.base).with_token(&host_session.token);
    assert_eq!(raw.channel_messages(&space.channel_id, i64::MAX, 50).await.unwrap().len(), 5);

    // A plain member (only @everyone perms) must NOT be able to clear.
    assert!(friend.clear_channel(&space.channel_id).await.is_err(), "non-moderator cannot clear a channel");
    assert_eq!(raw.channel_messages(&space.channel_id, i64::MAX, 50).await.unwrap().len(), 5, "rejected clear left messages");

    // Owner clears just #general.
    host.clear_channel(&space.channel_id).await.unwrap();
    assert!(raw.channel_messages(&space.channel_id, i64::MAX, 50).await.unwrap().is_empty(), "#general cleared");
    assert_eq!(raw.channel_messages(&off_topic, i64::MAX, 50).await.unwrap().len(), 3, "#off-topic untouched");
    assert_eq!(host.list_members(&space.server_id).await.unwrap().len(), 2, "members kept after channel clear");
    assert_eq!(host.list_channels(&space.server_id).await.unwrap().iter().filter(|c| c.purpose.as_deref() != Some("feed")).count(), 2, "channels kept after channel clear");

    // Owner clears the ENTIRE server's content.
    host.clear_server_content(&space.server_id).await.unwrap();
    assert!(raw.channel_messages(&off_topic, i64::MAX, 50).await.unwrap().is_empty(), "server clear emptied #off-topic");
    assert_eq!(host.list_members(&space.server_id).await.unwrap().len(), 2, "members kept after server clear");
    assert_eq!(host.list_channels(&space.server_id).await.unwrap().iter().filter(|c| c.purpose.as_deref() != Some("feed")).count(), 2, "channels kept after server clear");
}

/// Next version: one device leaves its read markers in its sealed slot on the real server
/// (`reads.v1`); nothing is published, so nothing wakes the sibling; the sibling takes them on
/// its next normal sync.
#[tokio::test]
async fn read_markers_reach_a_sibling_without_waking_it() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut phone, _) = user(&server.base, "alicereads").await;
    let (mut mac, _) = device(&server.base, &a_session, &mut phone).await;

    let ws_url = format!("{}/api/ws", server.base.replacen("http", "ws", 1));
    let (rt, mut events) = RealtimeClient::connect(ws_url, a_session.token.clone());
    rt.subscribe(format!("user:{}", a_session.user_id));
    tokio::time::sleep(Duration::from_millis(300)).await;
    while events.try_recv().is_ok() {}

    let body = br#"{"m":{"c1":{"at":1800000000000,"id":"m1"}},"v":1}"#.to_vec();
    assert_eq!(mac.share_with_siblings("reads.v1", body.clone()).await.expect("store reads"), 1);
    let woke = tokio::time::timeout(Duration::from_millis(1500), async {
        loop {
            match events.recv().await {
                Some(RtEvent::Message { topic, event, .. }) if topic.starts_with("user:") => return Some(event),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await;
    assert!(woke.is_err(), "nothing announced on the account's topic: {woke:?}");

    // The phone's ordinary sync picks them up (and nothing else arrived in its mailbox).
    phone.process_control_inbox(&a_session.user_id).await.unwrap();
    let got = phone.take_sibling_payloads();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].kind.as_str(), got[0].body.clone()), ("reads.v1", body.clone()));
    // The mac's own slot is never handed back to it.
    mac.process_control_inbox(&a_session.user_id).await.unwrap();
    assert!(mac.take_sibling_payloads().iter().all(|p| p.kind != "reads.v1"));
}

/// The next event named `want` on `events` within a few seconds (others are skipped).
async fn next_event(events: &mut tokio::sync::mpsc::UnboundedReceiver<RtEvent>, want: &str) -> serde_json::Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, events.recv()).await {
            Ok(Some(RtEvent::Message { event, payload, .. })) if event == want => return payload,
            Ok(Some(_)) => continue,
            other => panic!("no {want} event within 5 s: {other:?}"),
        }
    }
}

fn status_of<T: std::fmt::Debug>(r: Result<T, skwod_sync::EngineError>) -> u16 {
    match r {
        Ok(_) => 200,
        Err(skwod_sync::EngineError::Client(skwod_sync::ClientError::Status { status, .. })) => status,
        Err(e) => panic!("not an HTTP answer: {e:?}"),
    }
}

/// Roles end to end through the core, as the apps drive them (0.56.3; the owner's report: a
/// member given a role with Manage Channels still could not manage channels). The owner makes a
/// role with the core's `create_role` (no position, as every app) and gives it to bob. Bob's
/// other device hears `roles_changed` at once on the server's topic; bob can now create, rename
/// and delete channels, and the owner reads bob's new channel's name and messages. A channel
/// override denying Manage Channels stops him in that channel only; once the role is taken away
/// he is refused again, and Kick works through a role too (a rank above members).
#[tokio::test]
async fn a_role_given_through_the_core_takes_effect_on_every_device() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, _) = user(&server.base, "rlalice").await;
    let (b_session, mut bob, _) = user(&server.base, "rlbob").await;
    let (c_session, mut carol, _) = user(&server.base, "rlcarol").await;
    let space = alice.create_space("space", "general").await.unwrap();
    let sid = space.server_id.clone();
    for (joiner, id) in [(&mut bob, &b_session.user_id), (&mut carol, &c_session.user_id)] {
        let code = alice.invite_to_space(&sid, "token", None).await.unwrap();
        assert!(!joiner.join_space(&code, &space.space_key_hex, &space.channel_id).await.unwrap().pending);
        alice.approve_member(&sid, id).await.unwrap();
    }
    // Bob's second device: a socket on the server's topic, as every app keeps.
    let ws_url = format!("{}/api/ws", server.base.replacen("http", "ws", 1));
    let (rt, mut bob_events) = RealtimeClient::connect(ws_url, b_session.token.clone());
    rt.subscribe(format!("server:{sid}"));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Without the role: refused.
    assert_eq!(status_of(bob.create_channel(&sid, "bobs").await), 403);
    let mods = alice.create_role(&sid, "Mods", 1 | 8).await.unwrap(); // Manage Channels | Kick
    let listed = bob.list_roles(&sid).await.unwrap();
    let role = listed.iter().find(|r| r.role_id == mods).expect("bob lists the role");
    assert_eq!((role.name.as_deref(), role.position), (Some("Mods"), 1), "named under the space key, ranked above members");
    next_event(&mut bob_events, "roles_changed").await;

    alice.assign_role(&sid, &b_session.user_id, &mods).await.unwrap();
    let said = next_event(&mut bob_events, "roles_changed").await;
    assert_eq!(said["server_id"].as_str(), Some(sid.as_str()));
    next_event(&mut bob_events, "channels_changed").await;

    // With it: bob makes a channel; the owner lists it by name and reads what bob writes there.
    let ch = bob.create_channel(&sid, "bobs").await.unwrap();
    next_event(&mut bob_events, "channels_changed").await;
    let names = |list: Vec<skwod_sync::engine::ChannelMeta>| list.into_iter().map(|c| (c.channel_id, c.name)).collect::<Vec<_>>();
    assert!(names(alice.list_channels(&sid).await.unwrap()).contains(&(ch.clone(), Some("bobs".into()))));
    bob.sync_channel_membership(&ch, &sid, &b_session.user_id).await.unwrap();
    bob.send_channel_message(&ch, "made by a mod").await.unwrap();
    settle(&mut [&mut alice, &mut bob]).await;
    alice.sync_channel_membership(&ch, &sid, &a_session.user_id).await.unwrap();
    assert_eq!(texts(alice.fetch_channel_messages(&ch, &a_session.user_id).await.unwrap()), ["made by a mod"]);
    // Rename, seen by the others under the space key; the change is announced.
    assert_eq!(bob.rename_channel(&ch, "  renamed ", None).await.unwrap(), "renamed");
    next_event(&mut bob_events, "channels_changed").await;
    assert!(names(carol.list_channels(&sid).await.unwrap()).contains(&(ch.clone(), Some("renamed".into()))));

    // Kick works through the role: a plain member is below bob's rank.
    let (d_session, mut dave, _) = user(&server.base, "rldave").await;
    let code = alice.invite_to_space(&sid, "token", None).await.unwrap();
    assert!(!dave.join_space(&code, &space.space_key_hex, &space.channel_id).await.unwrap().pending);
    let bob_api = ApiClient::new(&server.base).with_token(&b_session.token);
    bob_api.delete(&format!("/api/servers/{sid}/members/{}", d_session.user_id)).await.expect("a mod kicks a plain member");

    // A channel override denying Manage Channels on the role: not in that channel, still elsewhere.
    alice.set_channel_override(&space.channel_id, Some(&mods), None, 0, 1).await.unwrap();
    next_event(&mut bob_events, "channels_changed").await;
    assert_eq!(status_of(bob.rename_channel(&space.channel_id, "nope", None).await), 403);
    assert_eq!(status_of(bob.rename_channel(&ch, "still mine", None).await), 200);

    // The owner edits the role through the core: new name, color, and Kick taken off.
    alice.update_role(&sid, &mods, Some("Moderators"), Some(1), Some("#FFAA00"), None).await.unwrap();
    next_event(&mut bob_events, "roles_changed").await;
    next_event(&mut bob_events, "channels_changed").await;
    let role = bob.list_roles(&sid).await.unwrap().into_iter().find(|r| r.role_id == mods).unwrap();
    assert_eq!((role.name.as_deref(), role.permissions, role.color.as_deref()), (Some("Moderators"), 1, Some("#ffaa00")));

    // Taken away: refused again, and announced.
    alice.remove_role(&sid, &b_session.user_id, &mods).await.unwrap();
    next_event(&mut bob_events, "roles_changed").await;
    next_event(&mut bob_events, "channels_changed").await;
    assert_eq!(status_of(bob.rename_channel(&ch, "again", None).await), 403);
    // 0.58: deleting is the owner's alone, refused before anything is sent.
    assert!(bob.delete_channel(&ch).await.is_err());
    assert_eq!(status_of(bob.create_channel(&sid, "another").await), 403);
    // The owner deletes bob's channel; it leaves everyone's list.
    alice.delete_channel(&ch).await.unwrap();
    next_event(&mut bob_events, "channels_changed").await;
    assert!(!names(carol.list_channels(&sid).await.unwrap()).iter().any(|(id, _)| id == &ch));
}

/// Hybrid post-quantum device identity against the real server: devices register with their PQ
/// key and co-signed prekeys, the key directory serves them, a session is started only on a
/// bundle whose PQ co-signatures verify, a linked device is anchored through its link code,
/// and key maintenance (replenish, rotation) keeps working with co-signatures.
#[tokio::test]
async fn post_quantum_identity_through_real_server() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "alicepq").await;
    let st = alice.pq_status();
    assert!(st.enrolled && st.server_has_key && st.prekeys_signed, "{st:?}");
    let (mut alice_mac, mac_peer) = device(&server.base, &a_session, &mut alice).await;
    assert!(alice_mac.pq_status().server_has_key);
    // The linked device's key was bound to the link code on both sides.
    let mine = alice.pq_devices(&a_session.user_id);
    assert!(mine.iter().any(|d| d.device_id == mac_peer.device_id && d.state == skwod_sync::engine::PqTrust::NotVerified), "{mine:?}");
    let (b_session, mut bob, bob_peer) = user(&server.base, "bobpq").await;
    meet(&mut alice, &mut bob).await;
    assert_eq!(alice.contact_pq_trust(&b_session.user_id), skwod_sync::engine::PqTrust::Classical, "nothing fetched yet");

    let convo = alice.open_dm(&b_session.user_id).await.unwrap();
    alice.send_dm(&convo, &bob_peer, "post-quantum hello").await.expect("send on a co-signed bundle");
    assert_eq!(alice.contact_pq_trust(&b_session.user_id), skwod_sync::engine::PqTrust::NotVerified);
    assert!(!alice.pq_update_required(&b_session.user_id));
    let got = bob.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap();
    bob.ack_inbox().await.unwrap();
    assert_eq!(texts(got), ["post-quantum hello"]);
    // Bob answers (his session with alice's mac is new, on its co-signed bundle). Alice's first
    // device reached him on a session she started, so he learns its key from her announcement,
    // sent at her next maintenance.
    bob.send_dm(&convo, &alice_peer, "and back").await.expect("reply");
    alice.pq_enroll().await.expect("announce");
    let _ = bob.poll_inbox().await;
    assert_eq!(bob.contact_pq_trust(&a_session.user_id), skwod_sync::engine::PqTrust::NotVerified, "{:?}", bob.pq_devices(&a_session.user_id));

    // Key maintenance with co-signatures is accepted by the server.
    bob.pq_enroll().await.expect("enroll is idempotent");
    bob.maintain_keys().await.expect("maintenance");
    let _ = alice_mac.poll_inbox().await;
}

/// The sealed envelopes waiting for `device` of the account behind `token`, as the host holds them.
async fn raw_inbox(base: &str, token: &str, device: &str) -> Vec<Vec<u8>> {
    let v = ApiClient::new(base).with_token(token).get(&format!("/api/e2ee/sealed/inbox?device_id={device}")).await.expect("inbox");
    v["envelopes"].as_array().unwrap().iter().map(|e| B64.decode(e["envelope"].as_str().unwrap()).unwrap()).collect()
}

fn wrapped(env: &[u8]) -> bool {
    env.starts_with(&skwod_crypto::mailbox::SEAL_MAGIC)
}

/// The post-quantum mailbox layer against the real server, with old and new builds on both ends:
/// new → new is wrapped, an older sender's unwrapped mail is still read by a new recipient, a new
/// sender sends unwrapped to an older recipient (which never published a key), and a device
/// linked between two new devices gets the hybrid link bundle.
#[tokio::test]
async fn post_quantum_mailbox_through_real_server() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "alicemb").await;
    let (b_session, mut bob, bob_peer) = user(&server.base, "bobmb").await;
    meet(&mut alice, &mut bob).await;
    for e in [&mut alice, &mut bob] {
        e.maintain_keys().await.expect("maintenance");
        assert!(e.mailbox_key_published(), "published at the first maintenance");
    }
    let convo = alice.open_dm(&b_session.user_id).await.unwrap();
    assert_eq!(convo, bob.open_dm(&a_session.user_id).await.unwrap());

    // New → new: what the host holds is wrapped; bob reads it.
    alice.send_dm(&convo, &bob_peer, "wrapped hello").await.expect("send");
    alice.send_dm(&convo, &bob_peer, "wrapped again").await.expect("send");
    let held = raw_inbox(&server.base, &b_session.token, &bob_peer.device_id).await;
    assert_eq!(held.len(), 2);
    assert!(held.iter().all(|e| wrapped(e)), "every envelope to bob is wrapped");
    let got = bob.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap();
    bob.ack_inbox().await.unwrap();
    assert_eq!(texts(got), ["wrapped hello", "wrapped again"]);

    // Old sender → new recipient: an older build sends unwrapped; bob still reads it.
    alice.set_classical_mailbox_for_test(true);
    alice.send_dm(&convo, &bob_peer, "unwrapped hey").await.expect("old-style send");
    let plain = raw_inbox(&server.base, &b_session.token, &bob_peer.device_id).await;
    assert_eq!(plain.len(), 1);
    assert!(!wrapped(&plain[0]));
    eprintln!("size: wrapped {} bytes, unwrapped {} bytes (same text length; ratchet payloads vary)", held[1].len(), plain[0].len());
    let got = bob.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap();
    bob.ack_inbox().await.unwrap();
    assert_eq!(texts(got), ["unwrapped hey"]);
    alice.set_classical_mailbox_for_test(false);

    // Bob replies: he looked alice up before she had a key; her listing now names one, so his
    // reply is wrapped.
    bob.refresh_devices_of(&a_session.user_id).await.unwrap();
    bob.send_dm(&convo, &alice_peer, "back to you").await.unwrap();
    let held = raw_inbox(&server.base, &a_session.token, &alice_peer.device_id).await;
    assert!(!held.is_empty() && held.iter().all(|e| wrapped(e)), "every envelope to alice is wrapped");
    assert_eq!(texts(alice.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap()), ["back to you"]);
    alice.ack_inbox().await.unwrap();

    // New sender → old recipient: carol's build has no mailbox keys; she gets unwrapped mail.
    let api = ApiClient::new(&server.base);
    let c_session = api.signup("carolmb", "password123").await.unwrap();
    let mut carol = Engine::new(ApiClient::new(&server.base).with_token(&c_session.token));
    carol.set_classical_mailbox_for_test(true);
    let carol_device = carol.register().await.unwrap();
    let carol_peer = PeerId { user_id: c_session.user_id.clone(), device_id: carol_device };
    carol.maintain_keys().await.unwrap();
    assert!(!carol.mailbox_key_published());
    meet(&mut alice, &mut carol).await;
    let convo_c = alice.open_dm(&c_session.user_id).await.unwrap();
    assert_eq!(convo_c, carol.open_dm(&a_session.user_id).await.unwrap());
    alice.send_dm(&convo_c, &carol_peer, "to an older app").await.expect("send");
    let held = raw_inbox(&server.base, &c_session.token, &carol_peer.device_id).await;
    assert!(!held.is_empty() && held.iter().all(|e| !wrapped(e)));
    assert_eq!(texts(carol.fetch_inbound_dm(&convo_c, &alice_peer, &c_session.user_id).await.unwrap()), ["to an older app"]);

    // Linking a new device between two new devices: the hybrid bundle (nothing classical).
    let (mut bob_tablet, _) = device(&server.base, &b_session, &mut bob).await;
    assert_eq!(bob.classical_link_bundles(), 0, "the approval bundle was hybrid");
    bob_tablet.maintain_keys().await.unwrap();
    assert!(bob_tablet.mailbox_key_published());
}


/// A user whose app predates post-quantum identities (no PQ key, no session proofs, no channel
/// checkpoints, no mailbox key).
async fn classical_user(base: &str, name: &str) -> (Session, Engine, PeerId) {
    let session = ApiClient::new(base).signup(name, "password123").await.unwrap();
    let mut engine = Engine::new(ApiClient::new(base).with_token(&session.token));
    engine.set_classical_build_for_test();
    let device = engine.register().await.expect("register");
    let peer = PeerId { user_id: session.user_id.clone(), device_id: device };
    (session, engine, peer)
}

/// Post-quantum session proof against the real server: both sides start a session at once, so
/// each receives on a session the other started with a key it has anchored. What arrives is held
/// until the sender's device proves the session over the wire, then shown, in order. An older
/// app (no PQ key) is not held at all.
#[tokio::test]
async fn post_quantum_session_proof_through_real_server() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, alice_peer) = user(&server.base, "alicesp").await;
    let (b_session, mut bob, bob_peer) = user(&server.base, "bobsp").await;
    meet(&mut alice, &mut bob).await;
    let convo = alice.open_dm(&b_session.user_id).await.unwrap();
    assert_eq!(convo, bob.open_dm(&a_session.user_id).await.unwrap());
    // Each starts a session on the other's co-signed bundle before reading anything.
    alice.send_dm(&convo, &bob_peer, "from alice").await.expect("alice send");
    bob.send_dm(&convo, &alice_peer, "from bob").await.expect("bob send");
    assert_eq!(alice.session_proven(&bob_peer), Some(true), "a session started on a co-signed bundle is proven");

    let (mut to_alice, mut to_bob, mut held_seen) = (Vec::new(), Vec::new(), false);
    for _ in 0..6 {
        to_bob.extend(texts(bob.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap()));
        bob.ack_inbox().await.unwrap();
        held_seen |= bob.held_for_session_proof() > 0 || alice.held_for_session_proof() > 0;
        to_alice.extend(texts(alice.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap()));
        alice.ack_inbox().await.unwrap();
        held_seen |= bob.held_for_session_proof() > 0 || alice.held_for_session_proof() > 0;
        if !to_alice.is_empty() && !to_bob.is_empty() && alice.held_for_session_proof() == 0 && bob.held_for_session_proof() == 0 {
            break;
        }
    }
    assert_eq!(to_bob, ["from alice"]);
    assert_eq!(to_alice, ["from bob"]);
    assert!(held_seen, "what came on a session started by the other side waited for its proof");
    assert_eq!((alice.held_for_session_proof(), bob.held_for_session_proof()), (0, 0));
    // The conversation carries on, both ways, on proven sessions.
    alice.send_dm(&convo, &bob_peer, "again").await.unwrap();
    assert_eq!(texts(bob.fetch_inbound_dm(&convo, &alice_peer, &b_session.user_id).await.unwrap()), ["again"]);
    bob.ack_inbox().await.unwrap();
    bob.send_dm(&convo, &alice_peer, "and again").await.unwrap();
    assert_eq!(texts(alice.fetch_inbound_dm(&convo, &bob_peer, &a_session.user_id).await.unwrap()), ["and again"]);
    alice.ack_inbox().await.unwrap();
    let notices: Vec<String> = alice.take_security_notices().into_iter().chain(bob.take_security_notices()).map(|n| n.kind).collect();
    assert!(!notices.iter().any(|k| k == "session_unconfirmed" || k == "session_hold_full"), "{notices:?}");

    // An older app on the other end: nothing is held, either way.
    let (c_session, mut carol, carol_peer) = classical_user(&server.base, "carolsp").await;
    meet(&mut alice, &mut carol).await;
    let convo_c = alice.open_dm(&c_session.user_id).await.unwrap();
    assert_eq!(convo_c, carol.open_dm(&a_session.user_id).await.unwrap());
    alice.send_dm(&convo_c, &carol_peer, "to an older app").await.expect("send to an older app");
    carol.send_dm(&convo_c, &alice_peer, "from an older app").await.expect("older app sends");
    assert_eq!(texts(carol.fetch_inbound_dm(&convo_c, &alice_peer, &c_session.user_id).await.unwrap()), ["to an older app"]);
    carol.ack_inbox().await.unwrap();
    assert_eq!(texts(alice.fetch_inbound_dm(&convo_c, &carol_peer, &a_session.user_id).await.unwrap()), ["from an older app"]);
    alice.ack_inbox().await.unwrap();
    assert_eq!(alice.held_for_session_proof(), 0);
}

/// Channel authorship integrity against the real server: an author's checkpoint confirms what a
/// reader read, the checkpoint itself is never shown, and an older app's messages read as before.
#[tokio::test]
async fn channel_checkpoints_through_real_server() {
    let Some(server) = start_server().await else { return };
    let (a_session, mut alice, _) = user(&server.base, "alicecc").await;
    let (b_session, mut bob, _) = user(&server.base, "bobcc").await;
    let (c_session, mut carol, _) = classical_user(&server.base, "carolcc").await;
    let space = alice.create_space("space", "general").await.unwrap();
    let channel = space.channel_id.clone();
    assert!(!bob.join_space(&space.invite_code, &space.space_key_hex, &channel).await.unwrap().pending);
    let carol_code = alice.invite_to_space(&space.server_id, "token", None).await.unwrap();
    assert!(!carol.join_space(&carol_code, &space.space_key_hex, &channel).await.unwrap().pending);
    alice.approve_member(&space.server_id, &b_session.user_id).await.unwrap();
    alice.approve_member(&space.server_id, &c_session.user_id).await.unwrap();
    alice.sync_channel_membership(&channel, &space.server_id, &a_session.user_id).await.unwrap();
    bob.sync_channel_membership(&channel, &space.server_id, &b_session.user_id).await.unwrap();
    carol.sync_channel_membership(&channel, &space.server_id, &c_session.user_id).await.unwrap();

    let mut ids = Vec::new();
    for t in ["one", "two", "three"] {
        ids.push(alice.send_channel_message(&channel, t).await.unwrap());
    }
    let old = carol.send_channel_message(&channel, "from an older app").await.unwrap();
    alice.flush_channel_checkpoint_for_test(&channel).await;
    settle(&mut [&mut bob, &mut carol, &mut alice]).await;
    bob.sync_channel_membership(&channel, &space.server_id, &b_session.user_id).await.unwrap();
    let got = texts(bob.fetch_channel_messages(&channel, &b_session.user_id).await.unwrap());
    assert_eq!(got, ["one", "two", "three", "from an older app"], "the checkpoint is never shown");
    for id in &ids {
        assert_eq!(bob.channel_message_integrity(&channel, id), skwod_sync::ChannelIntegrity::Confirmed, "{id}");
    }
    assert_eq!(bob.channel_message_integrity(&channel, &old), skwod_sync::ChannelIntegrity::Classical);
    assert!(!bob.take_security_notices().iter().any(|n| n.kind == "channel_unconfirmed"));
    // The older app reads alice's messages as before. It is handed the checkpoint like any
    // body, and it is a kind it files apart (hidden) and never announces (quiet).
    let seen = carol.fetch_channel_messages(&channel, &c_session.user_id).await.unwrap();
    let (hidden, shown): (Vec<String>, Vec<String>) = seen.into_iter().map(|m| m.text).partition(|t| skwod_sync::Traffic::of(t).hidden);
    assert_eq!(shown, ["one", "two", "three"]);
    assert_eq!(hidden.len(), 1);
    assert!(hidden[0].starts_with(skwod_sync::CHECKPOINT_PREFIX) && !skwod_sync::Traffic::notifies(&hidden[0]));
}
