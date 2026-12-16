//! 0.57: direct-message calls (`dm_calls.rs`) and the session capability that keeps their rings
//! away from older apps (`auth::put_capabilities`).

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower::ServiceExt;

use crate::state::AppState;
use crate::tests::{login, send, signup, test_state};
use crate::voice_state::{apply_listing, unauthorized};

fn b64(v: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(v)
}

async fn seed_livekit(state: &AppState) {
    for (name, value) in [("livekit_url", "wss://sfu.example.org"), ("livekit_api_key", "lk_testkey"), ("livekit_api_secret", "test-secret-value")] {
        sqlx::query("INSERT INTO instance_secrets (name, value, created_at) VALUES ($1, $2, 0)").bind(name).bind(value.as_bytes()).execute(&state.db).await.unwrap();
    }
}

struct World {
    app: Router,
    server: String,
    /// (user id, token)
    alice: (String, String),
    bob: (String, String),
    carol: (String, String),
    /// alice ↔ bob
    one: String,
    /// alice, bob, carol
    group: String,
}

/// Three people in one skwod (so each may reach the others), a 1:1 and a group conversation.
async fn world(state: &AppState) -> World {
    let app = crate::api::router(state.clone());
    let alice = signup(&app, "alice").await;
    let bob = signup(&app, "bob").await;
    let carol = signup(&app, "carol").await;
    let (_, body) = send(&app, "POST", "/api/servers", Some(&alice.1), Some(json!({ "name_ciphertext": b64(b"s") }))).await;
    let server = body["server_id"].as_str().unwrap().to_string();
    for who in [&bob, &carol] {
        let (_, body) = send(&app, "POST", &format!("/api/servers/{server}/invites"), Some(&alice.1), Some(json!({ "kind": "token" }))).await;
        let code = body["code"].as_str().unwrap().to_string();
        let (status, res) = send(&app, "POST", &format!("/api/invites/{code}/accept"), Some(&who.1), None).await;
        assert_eq!(status, StatusCode::OK, "{res}");
    }
    let (_, body) = send(&app, "POST", "/api/dms", Some(&alice.1), Some(json!({ "participant_ids": [bob.0] }))).await;
    let one = body["conversation_id"].as_str().unwrap().to_string();
    let (_, body) = send(&app, "POST", "/api/dms", Some(&alice.1), Some(json!({ "participant_ids": [bob.0, carol.0] }))).await;
    let group = body["conversation_id"].as_str().unwrap().to_string();
    World { app, server, alice, bob, carol, one, group }
}

async fn declare(app: &Router, token: &str) -> Value {
    let (status, body) = send(app, "PUT", "/api/auth/capabilities", Some(token), Some(json!({ "capabilities": ["dm_calls", "teleport"] }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn dm_rings(app: &Router, token: &str) -> Vec<Value> {
    let (status, body) = send(app, "GET", "/api/dm-rings", Some(token), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["rings"].as_array().unwrap().clone()
}

#[tokio::test]
async fn capabilities_keep_known_names_only_and_survive_a_rotation() {
    let state = test_state().await;
    let app = crate::api::router(state.clone());
    let (_, token) = signup(&app, "rotating").await;
    let body = declare(&app, &token).await;
    assert_eq!(body["capabilities"], json!(["dm_calls"]), "an unknown name is dropped");
    assert!(crate::auth::session_has(&state, &crate::auth::token_hash(&token), "dm_calls").await);
    assert!(!crate::auth::session_has(&state, &crate::auth::token_hash(&token), "teleport").await);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/rotate")
        .header("authorization", format!("Bearer {token}"))
        .header(crate::auth::ROTATION_KEY_HEADER, "k".repeat(64))
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let v: Value = serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let rotated = v["token"].as_str().unwrap();
    assert!(crate::auth::session_has(&state, &crate::auth::token_hash(rotated), "dm_calls").await, "the rotated token keeps what its app said");
    // Said again with the old token (in its grace, after the rotation): it reaches the new one.
    send(&app, "PUT", "/api/auth/capabilities", Some(rotated), Some(json!({ "capabilities": [] }))).await;
    send(&app, "PUT", "/api/auth/capabilities", Some(&token), Some(json!({ "capabilities": ["dm_calls"] }))).await;
    assert!(crate::auth::session_has(&state, &crate::auth::token_hash(rotated), "dm_calls").await, "a late opt-in on the old token is not lost");

    // Saying nothing takes it back; another session never had it.
    send(&app, "PUT", "/api/auth/capabilities", Some(rotated), Some(json!({ "capabilities": [] }))).await;
    assert!(!crate::auth::session_has(&state, &crate::auth::token_hash(rotated), "dm_calls").await);
    let other = login(&app, "rotating").await;
    assert!(!crate::auth::session_has(&state, &crate::auth::token_hash(&other), "dm_calls").await);
}

#[tokio::test]
async fn a_dm_call_token_is_for_participants_only_and_fails_closed() {
    let state = test_state().await;
    let w = world(&state).await;
    let path = |c: &str| format!("/api/dms/{c}/voice-token");

    // No call service: 503 with its code, to a participant only.
    let (status, body) = send(&w.app, "POST", &path(&w.one), Some(&w.alice.1), None).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("voice_off")));
    assert_eq!(send(&w.app, "POST", &path(&w.one), Some(&w.carol.1), None).await.0, StatusCode::FORBIDDEN);

    seed_livekit(&state).await;
    let (status, body) = send(&w.app, "POST", &path(&w.one), Some(&w.bob.1), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["room"], format!("skwod-dm-{}", w.one));
    let claims = crate::voice::verify::verify(body["token"].as_str().unwrap(), "test-secret-value").unwrap();
    assert_eq!(claims["sub"], w.bob.0.as_str());
    assert_eq!(claims["video"]["room"], format!("skwod-dm-{}", w.one));
    assert_eq!(claims["video"]["canPublish"], true);
    assert_eq!(claims["video"]["canPublishSources"], json!(["microphone", "camera", "screen_share", "screen_share_audio"]));
    assert_eq!(claims["video"]["canPublishData"], false, "nobody in a DM room sends data messages");

    // Not a participant: 403, the same as a message would get.
    assert_eq!(send(&w.app, "POST", &path(&w.one), Some(&w.carol.1), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "POST", &path("no-such-conversation"), Some(&w.carol.1), None).await.0, StatusCode::FORBIDDEN);
    // The group works for all three; someone who left it is refused.
    assert_eq!(send(&w.app, "POST", &path(&w.group), Some(&w.carol.1), None).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "POST", &format!("/api/dms/{}/leave", w.group), Some(&w.carol.1), None).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "POST", &path(&w.group), Some(&w.carol.1), None).await.0, StatusCode::FORBIDDEN);

    // A block either way ends the 1:1's calls.
    assert!(send(&w.app, "PUT", &format!("/api/blocks/{}", w.alice.0), Some(&w.bob.1), None).await.0.is_success());
    assert_eq!(send(&w.app, "POST", &path(&w.one), Some(&w.alice.1), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "POST", &path(&w.one), Some(&w.bob.1), None).await.0, StatusCode::FORBIDDEN);

    // A self-conversation has nobody to call.
    let (_, body) = send(&w.app, "POST", "/api/dms", Some(&w.alice.1), Some(json!({ "participant_ids": [] }))).await;
    let me = body["conversation_id"].as_str().unwrap().to_string();
    assert_eq!(send(&w.app, "POST", &path(&me), Some(&w.alice.1), None).await.0, StatusCode::BAD_REQUEST);

    // The waiting room never reaches these routes.
    for p in ["/api/dms/x/voice-token", "/api/dms/x/ring", "/api/dms/x/ring/decline", "/api/dm-rings"] {
        assert!(!crate::admission::waiting_room_allows(&Method::POST, p, "u"), "{p}");
        assert!(!crate::admission::waiting_room_allows(&Method::GET, p, "u"), "{p}");
    }
    let _ = &w.server;
}

#[tokio::test]
async fn a_group_over_ten_people_cannot_call() {
    let state = test_state().await;
    seed_livekit(&state).await;
    let app = crate::api::router(state.clone());
    let owner = signup(&app, "big0").await;
    let (_, body) = send(&app, "POST", "/api/servers", Some(&owner.1), Some(json!({ "name_ciphertext": b64(b"s") }))).await;
    let server = body["server_id"].as_str().unwrap().to_string();
    let mut ids = Vec::new();
    for i in 1..=10 {
        let who = signup(&app, &format!("big{i}")).await;
        let (_, body) = send(&app, "POST", &format!("/api/servers/{server}/invites"), Some(&owner.1), Some(json!({ "kind": "token" }))).await;
        send(&app, "POST", &format!("/api/invites/{}/accept", body["code"].as_str().unwrap()), Some(&who.1), None).await;
        ids.push(who.0);
    }
    let (_, body) = send(&app, "POST", "/api/dms", Some(&owner.1), Some(json!({ "participant_ids": ids }))).await;
    let eleven = body["conversation_id"].as_str().unwrap().to_string();
    assert_eq!(send(&app, "POST", &format!("/api/dms/{eleven}/voice-token"), Some(&owner.1), None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, "POST", &format!("/api/dms/{eleven}/ring"), Some(&owner.1), None).await.0, StatusCode::BAD_REQUEST);
    let (_, body) = send(&app, "POST", "/api/dms", Some(&owner.1), Some(json!({ "participant_ids": ids[..9] }))).await;
    let ten = body["conversation_id"].as_str().unwrap().to_string();
    assert_eq!(send(&app, "POST", &format!("/api/dms/{ten}/voice-token"), Some(&owner.1), None).await.0, StatusCode::OK);
}

/// A room token for someone who may not speak names no source (and so no screen share); one who
/// may speak gets microphone, camera and screen share.
#[tokio::test]
async fn room_tokens_grant_screen_share_exactly_with_speak() {
    let t = crate::voice::sign_jwt("k", "s", "skwod-x", "u", 0, false);
    let claims = crate::voice::verify::verify(&t, "s").unwrap();
    assert_eq!((claims["video"]["canPublish"].as_bool(), claims["video"]["canPublishSources"].clone()), (Some(false), json!([])));
    let t = crate::voice::sign_jwt("k", "s", "skwod-x", "u", 0, true);
    let claims = crate::voice::verify::verify(&t, "s").unwrap();
    assert!(claims["video"]["canPublishSources"].as_array().unwrap().contains(&json!("screen_share")));
}

#[tokio::test]
async fn dm_rings_reach_only_sessions_that_declared_them() {
    let state = test_state().await;
    let w = world(&state).await;
    seed_livekit(&state).await;
    // Bob has an updated app (declared) and an older one (not).
    let bob_new = login(&w.app, "bob").await;
    declare(&w.app, &bob_new).await;
    let bob_old = w.bob.1.clone();

    let (status, body) = send(&w.app, "POST", &format!("/api/dms/{}/ring", w.one), Some(&w.alice.1), None).await;
    assert_eq!((status, body["rang"].as_i64()), (StatusCode::OK, Some(1)), "{body}");
    let rings = dm_rings(&w.app, &bob_new).await;
    assert_eq!(rings.len(), 1);
    assert_eq!((rings[0]["conversation_id"].as_str(), rings[0]["from"].as_str(), rings[0]["is_group"].as_bool()), (Some(w.one.as_str()), Some(w.alice.0.as_str()), Some(false)));
    assert!(dm_rings(&w.app, &bob_old).await.is_empty(), "an older session is never handed a DM ring");
    // Never as a room ring, to anyone.
    for t in [&bob_new, &bob_old] {
        assert!(send(&w.app, "GET", "/api/rings", Some(t), None).await.1["rings"].as_array().unwrap().is_empty());
    }
    assert!(dm_rings(&w.app, &w.alice.1).await.is_empty(), "the caller is not rung");
    assert!(dm_rings(&w.app, &w.carol.1).await.is_empty(), "not in the conversation");

    // Only the caller cancels.
    assert_eq!(send(&w.app, "DELETE", &format!("/api/dms/{}/ring", w.one), Some(&bob_new), None).await.1["cancelled"], false);
    assert_eq!(send(&w.app, "DELETE", &format!("/api/dms/{}/ring", w.one), Some(&w.alice.1), None).await.1["cancelled"], true);
    assert!(dm_rings(&w.app, &bob_new).await.is_empty());

    // Joining answers it; declining ends it for the decliner.
    send(&w.app, "POST", &format!("/api/dms/{}/ring", w.one), Some(&w.alice.1), None).await;
    assert_eq!(send(&w.app, "POST", &format!("/api/dms/{}/voice-token", w.one), Some(&bob_new), None).await.0, StatusCode::OK);
    assert!(dm_rings(&w.app, &bob_new).await.is_empty());
    send(&w.app, "POST", &format!("/api/dms/{}/ring", w.one), Some(&w.alice.1), None).await;
    assert_eq!(send(&w.app, "POST", &format!("/api/dms/{}/ring/decline", w.one), Some(&bob_new), None).await.1["declined"], true);
    assert!(dm_rings(&w.app, &bob_new).await.is_empty());
    // Rate-limited (three per conversation per minute).
    assert_eq!(send(&w.app, "POST", &format!("/api/dms/{}/ring", w.one), Some(&w.alice.1), None).await.0, StatusCode::TOO_MANY_REQUESTS);

    // In a group, someone who blocked the caller is not rung, and a block after the ring
    // started hides it.
    let carol_new = login(&w.app, "carol").await;
    declare(&w.app, &carol_new).await;
    assert!(send(&w.app, "PUT", &format!("/api/blocks/{}", w.bob.0), Some(&w.carol.1), None).await.0.is_success());
    let (_, body) = send(&w.app, "POST", &format!("/api/dms/{}/ring", w.group), Some(&bob_new), None).await;
    assert_eq!(body["rang"], 1, "alice only: {body}");
    assert!(dm_rings(&w.app, &carol_new).await.is_empty());
    assert_eq!(send(&w.app, "POST", &format!("/api/dms/{}/ring", w.group), Some(&w.carol.1), None).await.1["rang"], 1, "alice only");
    assert_eq!(dm_rings(&w.app, &bob_new).await.len(), 0, "carol blocked bob: bob is not rung by her");
    let alice_new = login(&w.app, "alice").await;
    declare(&w.app, &alice_new).await;
    assert_eq!(dm_rings(&w.app, &alice_new).await.len(), 1, "the newest ring in the group: carol's");
    // Someone who left is no longer rung.
    send(&w.app, "POST", &format!("/api/dms/{}/leave", w.group), Some(&w.alice.1), None).await;
    assert!(dm_rings(&w.app, &alice_new).await.is_empty());
}

#[tokio::test]
async fn dm_ring_events_go_only_to_declared_sockets() {
    let state = test_state().await;
    let w = world(&state).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = w.app.clone();
    tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    let url = format!("ws://{addr}/api/ws");
    let bob_new = login(&w.app, "bob").await;
    declare(&w.app, &bob_new).await;
    let topic = format!("user:{}", w.bob.0);

    async fn open(url: &str, token: &str, topic: &str) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
        let (mut ws, _) = tokio_tungstenite::connect_async(crate::ws::authed(url, token)).await.unwrap();
        ws.send(WsMessage::Text(json!({ "type": "subscribe", "topic": topic }).to_string())).await.unwrap();
        loop {
            let v = next(&mut ws).await;
            if v["type"] == "subscribed" {
                return ws;
            }
        }
    }
    async fn next(ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>) -> Value {
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("a frame").unwrap().unwrap();
            if msg.is_text() {
                return serde_json::from_str(msg.to_text().unwrap()).unwrap();
            }
        }
    }
    let mut new_ws = open(&url, &bob_new, &topic).await;
    let mut old_ws = open(&url, &w.bob.1, &topic).await;

    send(&w.app, "POST", &format!("/api/dms/{}/ring", w.one), Some(&w.alice.1), None).await;
    let v = next(&mut new_ws).await;
    assert_eq!((v["event"].as_str(), v["payload"]["conversation_id"].as_str()), (Some("dm_ring"), Some(w.one.as_str())));
    // A marker on the same topic: the older socket's next event is it, not the DM ring.
    state.rt.publish(&topic, "marker", json!({}));
    let v = next(&mut old_ws).await;
    assert_eq!(v["event"], "marker", "the older app was not handed the DM ring: {v}");

    // A socket that connects later is handed the live ring only if its session declared.
    let mut late_new = open(&url, &bob_new, &topic).await;
    let v = next(&mut late_new).await;
    assert_eq!((v["event"].as_str(), v["payload"]["replay"].as_bool()), (Some("dm_ring"), Some(true)));
    let mut late_old = open(&url, &w.bob.1, &topic).await;
    state.rt.publish(&topic, "marker", json!({}));
    assert_eq!(next(&mut late_old).await["event"], "marker");
}

fn participant(identity: &str) -> Value {
    json!({ "identity": identity, "state": "ACTIVE", "joined_at": 1, "tracks": [{ "source": "MICROPHONE", "muted": false }, { "source": "SCREEN_SHARE", "muted": false }] })
}

#[tokio::test]
async fn who_is_in_a_dm_call_goes_to_its_participants_and_others_are_removed() {
    let state = test_state().await;
    let w = world(&state).await;
    let room = format!("skwod-dm-{}", w.one);
    let listing = vec![(room.clone(), vec![participant(&w.alice.0), participant(&w.bob.0), participant(&w.carol.0)])];

    // Carol is not in the 1:1: she is not listed, and she is removed.
    apply_listing(&state, listing.clone()).await;
    let snap = state.voice_states.dm_snapshot();
    assert_eq!(snap.len(), 1);
    let listed: Vec<&str> = snap[0].1["participants"].as_array().unwrap().iter().map(|p| p["user_id"].as_str().unwrap()).collect();
    assert_eq!(listed.len(), 2);
    assert!(!listed.contains(&w.carol.0.as_str()));
    assert_eq!(snap[0].1["participants"][0]["screen"], true);
    assert!(state.voice_states.snapshot(&w.server).is_empty(), "a DM call is never in a server's voice state");
    assert_eq!(unauthorized(&state, &listing).await, vec![(room.clone(), w.carol.0.clone())]);
    assert_eq!(crate::dm_calls::visible_voice_states(&state, &w.carol.0).await.len(), 0);
    assert_eq!(crate::dm_calls::visible_voice_states(&state, &w.bob.0).await.len(), 1);

    // A block in the 1:1 removes both sides at the next look.
    assert!(send(&w.app, "PUT", &format!("/api/blocks/{}", w.alice.0), Some(&w.bob.1), None).await.0.is_success());
    let mut out = unauthorized(&state, &listing).await;
    out.sort();
    let mut want = vec![(room.clone(), w.alice.0.clone()), (room.clone(), w.bob.0.clone()), (room.clone(), w.carol.0.clone())];
    want.sort();
    assert_eq!(out, want);

    // The room empties: its state goes.
    apply_listing(&state, Vec::new()).await;
    assert!(state.voice_states.dm_snapshot().is_empty());
}

#[tokio::test]
async fn the_p2p_tunnel_admits_a_dm_room_by_the_same_rules() {
    let state = test_state().await;
    let w = world(&state).await;
    let room = format!("skwod-dm-{}", w.group);
    assert!(crate::p2p::room_allowed(&state, &w.carol.1, &room, &w.carol.0).await);
    assert!(!crate::p2p::room_allowed(&state, &w.carol.1, &room, &w.bob.0).await, "the token's identity must be the session's");
    send(&w.app, "POST", &format!("/api/dms/{}/leave", w.group), Some(&w.carol.1), None).await;
    assert!(!crate::p2p::room_allowed(&state, &w.carol.1, &room, &w.carol.0).await, "left the group");
    let one = format!("skwod-dm-{}", w.one);
    assert!(!crate::p2p::room_allowed(&state, &w.carol.1, &one, &w.carol.0).await, "not in it");
    assert!(crate::p2p::room_allowed(&state, &w.alice.1, &one, &w.alice.0).await);
}
