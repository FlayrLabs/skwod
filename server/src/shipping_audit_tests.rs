//! The shipping-product security audit of 2026-12-03
//! (`docs/security/AUDIT-2026-12-03-mythos-skwod-shipping.md`): one test (at least) per server
//! finding fixed. Named after the report's finding ids.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{json, Value};

use crate::audit_tests::{hosted, invite, waiting};
use crate::tests::{send, test_state};

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn open_ws(addr: std::net::SocketAddr, token: &str) -> Ws {
    // The client side may send big frames: the limits under test are the server's.
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig { max_frame_size: None, max_message_size: None, ..Default::default() };
    let (ws, _) = tokio_tungstenite::connect_async_with_config(crate::ws::authed(&format!("ws://{addr}/api/ws"), token), Some(config), false).await.unwrap();
    ws
}

/// Does the server end this socket within `within` (a close frame, an error or the end)?
async fn closed_within(ws: &mut Ws, within: Duration) -> bool {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    let ended = async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return true,
                Some(Ok(_)) => continue,
            }
        }
    };
    tokio::time::timeout(within, ended).await.unwrap_or(false)
}

/// Read text frames until one contains `needle`.
async fn hears(ws: &mut Ws, needle: &str, within: Duration) -> bool {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    let heard = async {
        while let Some(Ok(m)) = ws.next().await {
            if matches!(&m, Message::Text(t) if t.contains(needle)) {
                return true;
            }
        }
        false
    };
    tokio::time::timeout(within, heard).await.unwrap_or(false)
}

// ---- M4: WebSocket frames are capped, and a waiting-room account gets a smaller cap ----

#[tokio::test]
async fn m4_an_oversized_frame_is_refused_from_its_header_before_its_payload() {
    use tokio::io::AsyncWriteExt;
    let state = test_state().await;
    let (_app, _owner, token, _server, _channel) = hosted(&state).await;
    let addr = crate::basics_tests::serve(&state).await;
    let mut ws = open_ws(addr, &token).await;
    // A masked text frame whose header declares 1 MiB, and no payload at all: a server that
    // waits to buffer the payload never answers; one that checks the header closes at once.
    let mut header = vec![0x81u8, 0x80 | 127];
    header.extend_from_slice(&(1u64 << 20).to_be_bytes());
    header.extend_from_slice(&[1, 2, 3, 4]);
    match ws.get_mut() {
        tokio_tungstenite::MaybeTlsStream::Plain(tcp) => tcp.write_all(&header).await.unwrap(),
        _ => unreachable!("plain ws in tests"),
    }
    assert!(closed_within(&mut ws, Duration::from_secs(3)).await, "the socket must be closed from the frame header");
}

#[tokio::test]
async fn m4_frames_are_capped_for_members_and_more_tightly_in_the_waiting_room() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let state = test_state().await;
    let (app, owner_id, token, server, _channel) = hosted(&state).await;
    let addr = crate::basics_tests::serve(&state).await;

    // A member: a 32 KiB frame is read (and answered), a 128 KiB one ends the socket.
    let mut ws = open_ws(addr, &token).await;
    ws.send(Message::Text("x".repeat(32 * 1024))).await.unwrap();
    assert!(hears(&mut ws, "invalid json", Duration::from_secs(3)).await, "a frame under the cap is read");
    ws.send(Message::Text("x".repeat(128 * 1024))).await.unwrap();
    assert!(closed_within(&mut ws, Duration::from_secs(3)).await, "a frame over the cap ends the socket");

    // The waiting room keeps a socket on its own topic (it hears `join_approved` there)…
    let code = invite(&app, &token, &server, json!({ "kind": "code" })).await;
    let (waiting_id, waiting_token) = waiting(&app, &code, "waiter").await;
    let mut ws = open_ws(addr, &waiting_token).await;
    ws.send(Message::Text(json!({"type":"subscribe","topic":format!("user:{waiting_id}")}).to_string())).await.unwrap();
    assert!(hears(&mut ws, "\"subscribed\"", Duration::from_secs(3)).await);
    // …but an 8 KiB frame, fine for a member, ends it.
    ws.send(Message::Text("x".repeat(8 * 1024))).await.unwrap();
    assert!(closed_within(&mut ws, Duration::from_secs(3)).await, "the waiting room's cap is smaller");
    let _ = owner_id;
}

// ---- M5: mention lists are bounded, counted in the quota and deleted with the message ----

#[tokio::test]
async fn m5_mentions_are_bounded_charged_and_deleted_with_the_message() {
    use crate::accounts_tests::{b64, first_device, space};
    let mut state = test_state().await;
    state.message_quota_bytes = 20_000;
    state.blob_free_floor_bytes = 0;
    let app = crate::api::router(state.clone());
    let (user, token) = crate::tests::signup(&app, "alice").await;
    let (_store, device) = first_device(&app, &token).await;
    let (_server, channel) = space(&app, &token).await;
    let path = format!("/api/channels/{channel}/messages");
    let body = |mentions: Vec<String>| json!({ "ciphertext": b64(b"ct"), "author_device_id": device, "message_id": uuid::Uuid::new_v4().to_string(), "mention_user_ids": mentions });

    // Bounded: 65 ids, one id of 65 characters, or a 65-character reply id is refused.
    let (status, _) = send(&app, "POST", &path, Some(&token), Some(body(vec!["u".into(); 65]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send(&app, "POST", &path, Some(&token), Some(body(vec!["u".repeat(65)]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let reply = json!({ "ciphertext": b64(b"ct"), "author_device_id": device, "message_id": uuid::Uuid::new_v4().to_string(), "reply_to_id": "r".repeat(65) });
    assert_eq!(send(&app, "POST", &path, Some(&token), Some(reply)).await.0, StatusCode::BAD_REQUEST);

    // Charged: each send stores ~4.3 KB of mentions and 2 bytes of ciphertext. A 20 KB quota
    // takes four of them, not hundreds.
    let full = vec!["u".repeat(64); 64];
    let mut accepted = 0;
    for _ in 0..12 {
        let (status, res) = send(&app, "POST", &path, Some(&token), Some(body(full.clone()))).await;
        match status {
            StatusCode::OK => accepted += 1,
            StatusCode::PAYLOAD_TOO_LARGE => break,
            other => panic!("{other}: {res}"),
        }
    }
    assert_eq!(accepted, 4, "the mention list counts against the quota");
    // The recount from the database agrees with what was charged.
    state.usage.forget_all();
    assert_eq!(send(&app, "POST", &path, Some(&token), Some(body(full.clone()))).await.0, StatusCode::PAYLOAD_TOO_LARGE, "the recount includes mentions");

    // Deleted with the message: nothing of it is left stored.
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM messages WHERE author_id = $1").bind(&user).fetch_all(&state.db).await.unwrap();
    for id in &ids {
        assert_eq!(send(&app, "DELETE", &format!("/api/messages/{id}"), Some(&token), None).await.0, StatusCode::OK);
    }
    let left: i64 = sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM messages WHERE mention_user_ids IS NOT NULL").fetch_one(&state.db).await.unwrap();
    assert_eq!(left, 0, "a deleted message keeps no mention list");
    state.usage.forget_all();
    let (status, res) = send(&app, "POST", &path, Some(&token), Some(body(full))).await;
    assert_eq!(status, StatusCode::OK, "deleting frees the space: {res}");
}

#[tokio::test]
async fn m5_a_dm_mention_list_is_charged_and_deleted_too() {
    use crate::accounts_tests::b64;
    let mut state = test_state().await;
    state.message_quota_bytes = 10_000;
    state.blob_free_floor_bytes = 0;
    let app = crate::api::router(state.clone());
    let (_, token) = crate::tests::signup(&app, "alice").await;
    let (_, dm) = send(&app, "POST", "/api/dms", Some(&token), Some(json!({ "participant_ids": [] }))).await;
    let dm = dm["conversation_id"].as_str().unwrap().to_string();
    let body = json!({ "ciphertext": b64(b"ct"), "mention_user_ids": vec!["u".repeat(64); 64] });
    let path = format!("/api/dms/{dm}/messages");
    let (status, res) = send(&app, "POST", &path, Some(&token), Some(body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let id = res["message_id"].as_str().unwrap().to_string();
    assert_eq!(send(&app, "POST", &path, Some(&token), Some(body.clone())).await.0, StatusCode::OK);
    assert_eq!(send(&app, "POST", &path, Some(&token), Some(body)).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(send(&app, "DELETE", &format!("/api/dm-messages/{id}"), Some(&token), None).await.0, StatusCode::OK);
    let kept: Option<String> = sqlx::query_scalar("SELECT mention_user_ids FROM dm_messages WHERE id = $1").bind(&id).fetch_one(&state.db).await.unwrap();
    assert_eq!(kept, None);
}

// ---- M6: the attachment quota holds against parallel creates; chunks re-check the floor ----

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn m6_parallel_creates_cannot_reserve_more_than_the_quota() {
    let mut state = crate::tests::test_state_concurrent().await;
    state.blob_quota_bytes = 1024 * 1024;
    state.blob_free_floor_bytes = 0;
    let app = crate::api::router(state.clone());
    let (user, token) = crate::tests::signup(&app, "alice").await;
    crate::accounts_tests::space(&app, &token).await;
    let creates: Vec<_> = (0..24)
        .map(|_| {
            let (app, token) = (app.clone(), token.clone());
            tokio::spawn(async move { send(&app, "POST", "/api/blobs", Some(&token), Some(json!({ "total_size": 1024 * 1024 }))).await.0 })
        })
        .collect();
    let mut created = 0;
    for c in creates {
        let status = c.await.unwrap();
        assert!(matches!(status, StatusCode::OK | StatusCode::PAYLOAD_TOO_LARGE), "{status}");
        created += (status == StatusCode::OK) as usize;
    }
    let reserved: i64 = sqlx::query_scalar("SELECT CAST(COALESCE(SUM(total_size), 0) AS BIGINT) FROM blobs WHERE owner_id = $1").bind(&user).fetch_one(&state.db).await.unwrap();
    assert_eq!((created, reserved), (1, 1024 * 1024), "exactly one quota's worth is reserved");
}

#[tokio::test]
async fn m6_a_chunk_is_refused_below_the_free_space_floor() {
    let mut state = test_state().await;
    state.blob_free_floor_bytes = 0;
    let app = crate::api::router(state.clone());
    let (_, token) = crate::tests::signup(&app, "alice").await;
    crate::accounts_tests::space(&app, &token).await;
    let (status, body) = send(&app, "POST", "/api/blobs", Some(&token), Some(json!({ "total_size": 8 }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["blob_id"].as_str().unwrap().to_string();
    // The disk fills up after the upload started.
    let mut full = state.clone();
    full.blob_free_floor_bytes = u64::MAX / 2;
    let full_app = crate::api::router(full);
    let (status, _) = crate::basics_tests::raw(&full_app, "PATCH", &format!("/api/blobs/{id}"), Some(&token), &[("upload-offset", "0")], vec![7u8; 8]).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE);
    let received: i64 = sqlx::query_scalar("SELECT received_bytes FROM blobs WHERE id = $1").bind(&id).fetch_one(&state.db).await.unwrap();
    assert_eq!(received, 0, "nothing was written");
    // With room again, the same chunk goes in.
    let (status, _) = crate::basics_tests::raw(&app, "PATCH", &format!("/api/blobs/{id}"), Some(&token), &[("upload-offset", "0")], vec![7u8; 8]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

// ---- L13: a stopped install reads only the instance's public identity ----

#[test]
fn l13_a_stopped_install_reads_only_public_instance_routes() {
    use axum::http::Method;
    for name in crate::admission::PUBLIC_INSTANCE_ROUTES {
        assert!(crate::auth::stopped_install_allows(&Method::GET, &format!("/api/instance/{name}")), "{name}");
    }
    for name in ["p2p", "server-creators", "name", "added-later"] {
        assert!(!crate::auth::stopped_install_allows(&Method::GET, &format!("/api/instance/{name}")), "{name}");
    }
}

// ---- L21: a removed device's open socket is closed at once, not at the next re-check ----

#[tokio::test]
async fn l21_a_removed_device_loses_its_open_socket_at_once() {
    use crate::accounts_tests::{first_device, linked_device, proof};
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let addr = crate::basics_tests::serve(&state).await;
    let (user_id, phone_token) = crate::tests::signup(&app, "alice").await;
    let (phone, phone_dev) = first_device(&app, &phone_token).await;
    let (_mac, mac_dev, mac_token) = linked_device(&app, "alice", &user_id, &phone, &phone_dev, &phone_token).await;
    // The session re-check timer is 60 s by default: anything heard within 3 s is the event.
    let mut ws = open_ws(addr, &mac_token).await;
    ws.send(Message::Text(json!({"type":"subscribe","topic":format!("user:{user_id}")}).to_string())).await.unwrap();
    assert!(hears(&mut ws, "\"subscribed\"", Duration::from_secs(3)).await);
    let path = format!("/api/e2ee/devices/{mac_dev}");
    let (status, _) = crate::tests::send_proved(&app, "DELETE", &path, &phone_token, None, &proof(&phone, "delete", &user_id, &mac_dev, b"")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(hears(&mut ws, "session ended", Duration::from_secs(3)).await || closed_within(&mut ws, Duration::from_secs(1)).await, "closed at once");
}

// ---- L14: blocks hold on every legacy DM write; a group can be left ----

#[tokio::test]
async fn l14_a_block_stops_dm_edits_and_reactions_and_a_group_can_be_left() {
    use crate::accounts_tests::b64;
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (alice_id, alice) = crate::tests::signup(&app, "alice").await;
    let (bob_id, bob) = crate::tests::signup(&app, "bobby").await;
    let (carol_id, _carol) = crate::tests::signup(&app, "carol").await;
    crate::tests::share_server(&state.db, &[&alice_id, &bob_id, &carol_id]).await;
    let (status, dm) = send(&app, "POST", "/api/dms", Some(&alice), Some(json!({ "participant_ids": [bob_id] }))).await;
    assert_eq!(status, StatusCode::OK, "{dm}");
    let dm = dm["conversation_id"].as_str().unwrap().to_string();
    let (status, sent) = send(&app, "POST", &format!("/api/dms/{dm}/messages"), Some(&bob), Some(json!({ "ciphertext": b64(b"hi") }))).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let message = sent["message_id"].as_str().unwrap().to_string();
    let reaction = json!({ "emoji_ciphertext": b64(b"e"), "emoji_hash": "h1" });
    assert_eq!(send(&app, "POST", &format!("/api/dm-messages/{message}/reactions"), Some(&bob), Some(reaction.clone())).await.0, StatusCode::OK);

    // Alice blocks Bob: his edit and his reaction are refused, like a send.
    assert_eq!(send(&app, "PUT", &format!("/api/blocks/{bob_id}"), Some(&alice), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, "POST", &format!("/api/dms/{dm}/messages"), Some(&bob), Some(json!({ "ciphertext": b64(b"hi") }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "PATCH", &format!("/api/dm-messages/{message}"), Some(&bob), Some(json!({ "ciphertext": b64(b"edited") }))).await.0, StatusCode::FORBIDDEN);
    let other = json!({ "emoji_ciphertext": b64(b"f"), "emoji_hash": "h2" });
    assert_eq!(send(&app, "POST", &format!("/api/dm-messages/{message}/reactions"), Some(&bob), Some(other)).await.0, StatusCode::FORBIDDEN);
    // A 1:1 conversation has no leave.
    assert_eq!(send(&app, "POST", &format!("/api/dms/{dm}/leave"), Some(&bob), None).await.0, StatusCode::BAD_REQUEST);

    // A group: Bob leaves, and then may neither read nor write in it.
    assert_eq!(send(&app, "DELETE", &format!("/api/blocks/{bob_id}"), Some(&alice), None).await.0, StatusCode::OK);
    let (status, group) = send(&app, "POST", "/api/dms", Some(&alice), Some(json!({ "participant_ids": [bob_id, carol_id] }))).await;
    assert_eq!(status, StatusCode::OK, "{group}");
    let group = group["conversation_id"].as_str().unwrap().to_string();
    assert_eq!(send(&app, "POST", &format!("/api/dms/{group}/messages"), Some(&bob), Some(json!({ "ciphertext": b64(b"hi") }))).await.0, StatusCode::OK);
    assert_eq!(send(&app, "POST", &format!("/api/dms/{group}/leave"), Some(&bob), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, "POST", &format!("/api/dms/{group}/messages"), Some(&bob), Some(json!({ "ciphertext": b64(b"hi") }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "GET", &format!("/api/dms/{group}/messages"), Some(&bob), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "POST", &format!("/api/dms/{group}/messages"), Some(&alice), Some(json!({ "ciphertext": b64(b"hi") }))).await.0, StatusCode::OK, "the others carry on");
}

// ---- L17: one depositor cannot use up a device's sealed-mail allowance ----

#[tokio::test]
async fn l17_one_source_gets_a_share_of_a_devices_deposits_and_refusals_cost_nothing() {
    use crate::accounts_tests::{b64, first_device};
    let mut state = test_state().await;
    state.blob_free_floor_bytes = 0;
    let app = crate::api::router(state.clone());
    let (user_id, token) = crate::tests::signup(&app, "alice").await;
    let (_store, device) = first_device(&app, &token).await;
    let deposit = |app: axum::Router, n: usize| {
        let (user_id, device) = (user_id.clone(), device.clone());
        async move {
            let messages: Vec<Value> = (0..n).map(|_| json!({ "user_id": user_id, "device_id": device, "delivery_key": b64(&[9u8; 32]), "envelope": b64(&[5u8; 10]) })).collect();
            let (status, body) = send(&app, "POST", "/api/e2ee/sealed/send", None, Some(json!({ "messages": messages }))).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body["results"].as_array().unwrap().iter().filter(|r| r["status"] == "ok").count()
        }
    };
    let per_source = crate::keydir::SEALED_RX_PER_SOURCE as usize;
    // One source floods: it gets its share, the rest is "busy"…
    assert_eq!(deposit(app.clone(), 250).await, per_source);
    assert_eq!(deposit(app.clone(), 250).await, 0);
    // …and the device still takes mail from anyone else.
    let other = app.clone().layer(axum::Extension(crate::client_key::P2pPeer { node: "othernode".into(), node_bytes: [7u8; 32], relayed: true }));
    assert_eq!(deposit(other, 10).await, 10, "an honest depositor is not answered busy");
}

// ---- L15: sign-in hashing has a process-wide ceiling and runs off the async workers ----

#[tokio::test]
async fn l15_sign_in_hashing_waits_for_a_slot() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    crate::tests::signup(&app, "alice").await;
    // Every Argon2 slot taken: a sign-in waits instead of hashing on a worker thread.
    let slots = crate::auth::hash_slots_for_tests();
    let total = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).clamp(1, 4) as u32;
    let held = slots.clone().acquire_many_owned(total).await.unwrap();
    let body = json!({ "username": "alice", "password": "correct horse" });
    let waiting = tokio::spawn({
        let app = app.clone();
        async move { send(&app, "POST", "/api/auth/login", None, Some(body)).await.0 }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!waiting.is_finished(), "no slot, no hashing");
    drop(held);
    assert_eq!(tokio::time::timeout(Duration::from_secs(30), waiting).await.unwrap().unwrap(), StatusCode::OK);
}

#[test]
fn l15_hashing_does_not_block_the_runtime() {
    // One worker thread: if the hash ran on it, the ticker could not run meanwhile.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let phc = crate::auth::hash_secret("correct horse").unwrap();
        let ticks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ticker = tokio::spawn({
            let ticks = ticks.clone();
            async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    ticks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        });
        let mut ok = true;
        for _ in 0..3 {
            ok &= crate::auth::verify_secret_async("correct horse".into(), phc.clone()).await.unwrap();
        }
        ticker.abort();
        assert!(ok);
        assert!(ticks.load(std::sync::atomic::Ordering::Relaxed) > 3, "the runtime kept running while hashing");
    });
}

// ---- L23: a p2p HTTP stream's head is bounded in time and size ----

#[tokio::test]
async fn l23_a_p2p_request_head_that_never_ends_is_cut_off() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let state = test_state().await;
    let router = crate::api::router(state.clone());

    // Slow: a request line that never finishes is dropped after the header timeout.
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let served = tokio::spawn(crate::p2p::serve_http_stream(server, router.clone(), Duration::from_millis(300)));
    client.write_all(b"GET /api/instance/identity HTTP/1.1\r\nhost: x\r\n").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), served).await.expect("the stream is closed after the header timeout").unwrap();

    // Big: a head larger than the buffer is refused (431), not buffered without end.
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let served = tokio::spawn(crate::p2p::serve_http_stream(server, router.clone(), Duration::from_secs(30)));
    let mut head = b"GET /api/instance/identity HTTP/1.1\r\nhost: x\r\nx-junk: ".to_vec();
    head.extend(std::iter::repeat_n(b'a', 2 * crate::p2p::P2P_MAX_HEAD));
    let _ = client.write_all(&head).await;
    let mut answer = vec![0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut answer)).await.expect("answered").unwrap();
    assert!(String::from_utf8_lossy(&answer[..n]).starts_with("HTTP/1.1 431"), "{}", String::from_utf8_lossy(&answer[..n]));
    let _ = tokio::time::timeout(Duration::from_secs(5), served).await.expect("and closed");

    // A normal request still works.
    let (mut client, server) = tokio::io::duplex(1 << 20);
    tokio::spawn(crate::p2p::serve_http_stream(server, router, Duration::from_secs(30)));
    client.write_all(b"GET /api/instance/identity HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));

    // A body far larger than the head limit is not affected by it (the limit bounds the head,
    // the body streams): a 300 KiB sealed deposit is read and answered, not refused with 431.
    let (mut client, server) = tokio::io::duplex(1 << 20);
    tokio::spawn(crate::p2p::serve_http_stream(server, crate::api::router(state.clone()), Duration::from_secs(30)));
    let body = json!({ "messages": [{ "user_id": "u", "device_id": "d", "delivery_key": "AAAA", "envelope": "A".repeat(300 * 1024) }] }).to_string();
    let request = format!("POST /api/e2ee/sealed/send HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
    client.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer)).await.unwrap().unwrap();
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 ") && !answer.starts_with("HTTP/1.1 431"), "{answer}");
}

// ---- L25: the tunnelled LiveKit must be on loopback or a private network ----

#[tokio::test]
async fn l25_livekit_is_tunnelled_only_on_a_local_address() {
    use crate::build47_tests::put_secret;
    let state = test_state().await;
    put_secret(&state, "livekit_udp_port", "7882").await;
    for (url, ok) in [
        ("ws://127.0.0.1:7880", true),
        ("ws://172.18.0.5:7880", true),
        ("ws://[::1]:7880", true),
        ("ws://[fd00::5]:7880", true),
        ("ws://8.8.8.8:7880", false),
        ("ws://[2001:4860::8888]:7880", false),
        ("ws://100.64.0.1:7880", false),
    ] {
        put_secret(&state, "livekit_url", url).await;
        assert_eq!(crate::p2p::livekit_target(&state).await.is_some(), ok, "{url}");
    }
}
