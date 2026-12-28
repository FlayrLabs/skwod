//! 0.57: bots (docs/BOTS.md). Run on SQLite, and on PostgreSQL under `SKWOD_TEST_POSTGRES`.

use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};
use skwod_crypto::bot::{self as cbot, BotApproval};
use skwod_crypto::link::{self, OwnerStatement};
use skwod_crypto::SignalStore;

use crate::accounts_tests::{b64, first_device, keys, post_as, proof, register};
use crate::audit_tests::{hosted, member};
use crate::perms;
use crate::state::{now_ms, AppState};
use crate::tests::{send, send_proved, test_state};

struct World {
    app: Router,
    state: AppState,
    owner: String,
    owner_t: String,
    owner_store: SignalStore,
    owner_dev: String,
    server: String,
    first: String,
}

async fn world() -> World {
    world_on(test_state().await).await
}

async fn world_on(state: AppState) -> World {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let (app, owner, owner_t, server, first) = hosted(&state).await;
    let (owner_store, owner_dev) = first_device(&app, &owner_t).await;
    World { app, state, owner, owner_t, owner_store, owner_dev, server, first }
}

async fn text_channel(w: &World) -> String {
    let (status, c) = send(&w.app, "POST", &format!("/api/servers/{}/channels", w.server), Some(&w.owner_t), Some(json!({ "name_ciphertext": b64(b"n"), "type": "text" }))).await;
    assert_eq!(status, StatusCode::OK, "{c}");
    c["channel_id"].as_str().unwrap().to_string()
}

/// Deny `deny` to `user` in `channel` (an override set by the owner).
async fn deny_user(app: &Router, owner: &str, channel: &str, user: &str, deny: i64) {
    let (status, res) = send(app, "PUT", &format!("/api/channels/{channel}/overrides"), Some(owner), Some(json!({ "user_id": user, "allow": 0, "deny": deny }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

/// The instance owner turns the host switch on or off (from their device).
async fn host_switch(w: &World, on: bool) -> StatusCode {
    let payload: &[u8] = if on { b"on" } else { b"off" };
    let p = proof(&w.owner_store, crate::bots::HOST_BOTS_OP, &w.owner, "instance", payload);
    send_proved(&w.app, "PUT", "/api/instance/bots", &w.owner_t, Some(json!({ "enabled": on })), &p).await.0
}

fn statement(w: &World, on: bool, seq: u64) -> OwnerStatement {
    OwnerStatement {
        v: link::OWNER_STATEMENT_V1,
        kind: cbot::STATEMENT_BOTS.into(),
        server_id: w.server.clone(),
        object: String::new(),
        body: cbot::bots_body(on),
        seq,
        at: now_ms(),
        device_id: w.owner_dev.clone(),
    }
}

fn statement_wire(st: &OwnerStatement, signer: &SignalStore) -> Value {
    json!({ "statement": {
        "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
        "seq": st.seq, "at": st.at, "device_id": st.device_id,
        "signature": b64(&signer.sign_owner_statement(st).unwrap()),
    }})
}

/// The skwod owner signs and sends a `bots` statement.
async fn skwod_switch(w: &World, on: bool, seq: u64) -> (StatusCode, Value) {
    let st = statement(w, on, seq);
    let p = proof(&w.owner_store, crate::bots::BOTS_ENABLED_OP, &w.owner, &w.server, &st.message());
    send_proved(&w.app, "POST", &format!("/api/servers/{}/bots/statement", w.server), &w.owner_t, Some(statement_wire(&st, &w.owner_store)), &p).await
}

/// A member with a device: (user, token, store, device).
async fn person(w: &World, name: &str) -> (String, String, SignalStore, String) {
    let (user, token) = member(&w.app, &w.owner_t, &w.server, name).await;
    let (store, dev) = first_device(&w.app, &token).await;
    (user, token, store, dev)
}

struct Bot {
    id: String,
    token: String,
    store: SignalStore,
    device: String,
    code: String,
}

/// `creator` makes a bot and `skwod-bot init` runs: register, device, key MAC.
async fn make_bot(w: &World, creator_t: &str, name: &str) -> Bot {
    let code = link::generate_code();
    let (status, res) = send(&w.app, "POST", &format!("/api/servers/{}/bots", w.server), Some(creator_t), Some(json!({ "username": name, "setup_id": cbot::bot_setup_id(&code) }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let id = res["bot_id"].as_str().unwrap().to_string();
    let (status, reg) = send(&w.app, "POST", "/api/bots/register", None, Some(json!({ "setup_id": cbot::bot_setup_id(&code) }))).await;
    assert_eq!(status, StatusCode::OK, "{reg}");
    assert_eq!(reg["user_id"], id.as_str());
    let token = reg["token"].as_str().unwrap().to_string();
    let mut store = SignalStore::generate();
    let (body, _) = keys(&mut store);
    let device = register(&w.app, &token, body).await;
    let mac = cbot::bot_key_mac(&code, &w.server, &id, &store.identity_key());
    let (status, res) = send(&w.app, "PUT", "/api/bots/me/key", Some(&token), Some(json!({ "key_mac": b64(&mac) }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    Bot { id, token, store, device, code }
}

fn approval(w: &World, bot: &Bot, creator: &str, creator_dev: &str, channels: &[&str], permissions: u32, seq: u64) -> BotApproval {
    BotApproval {
        v: cbot::BOT_APPROVAL_V1,
        server_id: w.server.clone(),
        bot_user_id: bot.id.clone(),
        creator_user_id: creator.into(),
        bot_identity_key: bot.store.identity_key(),
        channel_ids: cbot::canonical_channels(channels.iter().map(|c| c.to_string()).collect()),
        permissions,
        seq,
        at: now_ms(),
        device_id: creator_dev.into(),
    }
}

async fn approve(w: &World, bot: &Bot, a: &BotApproval, signer: &SignalStore, token: &str) -> (StatusCode, Value) {
    let creator_mac = cbot::bot_creator_mac(&bot.code, &w.server, &bot.id, &a.creator_user_id, &signer.identity_key());
    let body = json!({
        "v": a.v, "device_id": a.device_id, "bot_identity_key": b64(&a.bot_identity_key), "channel_ids": a.channel_ids,
        "permissions": a.permissions, "seq": a.seq, "at": a.at,
        "signature": b64(&signer.sign_bot_approval(a).unwrap()), "creator_mac": b64(&creator_mac),
    });
    send(&w.app, "PUT", &format!("/api/bots/{}/approval", bot.id), Some(token), Some(body)).await
}

const RSR: u32 = cbot::BOT_READ | cbot::BOT_SEND | cbot::BOT_REACT;

/// Host on, owner on: the chain every bot test starts from.
async fn enabled_world() -> World {
    enabled(world().await).await
}

async fn enabled(w: World) -> World {
    assert_eq!(host_switch(&w, true).await, StatusCode::OK);
    let (status, res) = skwod_switch(&w, true, 1).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    w
}

async fn bot_perms(w: &World, bot: &str, channel: Option<&str>) -> i64 {
    crate::structure::effective_permissions(&w.state, &w.server, bot, channel).await.unwrap_or(-1)
}

// ---- the three switches ----

#[tokio::test]
async fn bots_need_the_host_then_the_owner_then_any_member_creates() {
    let w = world().await;
    let (_, carol_t, _, _) = person(&w, "carol").await;
    let create = |t: String| {
        let app = w.app.clone();
        let server = w.server.clone();
        async move { send(&app, "POST", &format!("/api/servers/{server}/bots"), Some(&t), Some(json!({ "username": "echo_bot", "setup_id": cbot::bot_setup_id(&link::generate_code()) }))).await }
    };
    // Host off: there is nothing to create (404), and the switch reads off.
    assert_eq!(create(carol_t.clone()).await.0, StatusCode::NOT_FOUND);
    let (_, s) = send(&w.app, "GET", "/api/instance/bots", Some(&carol_t), None).await;
    assert_eq!(s["enabled"], false);
    // Only the instance owner flips it, and only from a device.
    assert_eq!(send(&w.app, "PUT", "/api/instance/bots", Some(&carol_t), Some(json!({ "enabled": true }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "PUT", "/api/instance/bots", Some(&w.owner_t), Some(json!({ "enabled": true }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(host_switch(&w, true).await, StatusCode::OK);
    // Host on, owner silent: refused.
    assert_eq!(create(carol_t.clone()).await.0, StatusCode::CONFLICT);
    // The owner statement: only the owner, only signed, only from the signing device.
    let st = statement(&w, true, 1);
    let carol_p = proof(&w.owner_store, crate::bots::BOTS_ENABLED_OP, &w.owner, &w.server, &st.message());
    let (status, _) = send_proved(&w.app, "POST", &format!("/api/servers/{}/bots/statement", w.server), &carol_t, Some(statement_wire(&st, &w.owner_store)), &carol_p).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let forged = SignalStore::generate();
    let p = proof(&w.owner_store, crate::bots::BOTS_ENABLED_OP, &w.owner, &w.server, &st.message());
    let (status, _) = send_proved(&w.app, "POST", &format!("/api/servers/{}/bots/statement", w.server), &w.owner_t, Some(statement_wire(&st, &forged)), &p).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send(&w.app, "POST", &format!("/api/servers/{}/bots/statement", w.server), Some(&w.owner_t), Some(statement_wire(&st, &w.owner_store))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no device proof");
    // A statement for another kind or with a non-canonical body is refused.
    let mut odd = statement(&w, true, 1);
    odd.body = "{\"enabled\": true}".into();
    let p = proof(&w.owner_store, crate::bots::BOTS_ENABLED_OP, &w.owner, &w.server, &odd.message());
    let (status, _) = send_proved(&w.app, "POST", &format!("/api/servers/{}/bots/statement", w.server), &w.owner_t, Some(statement_wire(&odd, &w.owner_store)), &p).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, res) = skwod_switch(&w, true, 1).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    // An older statement cannot replace it.
    assert_eq!(skwod_switch(&w, false, 1).await.0, StatusCode::CONFLICT);
    // Now any member creates.
    let (status, res) = create(carol_t.clone()).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    // Names: must end in _bot, unique; a person cannot sign up as one.
    let (status, _) = send(&w.app, "POST", &format!("/api/servers/{}/bots", w.server), Some(&carol_t), Some(json!({ "username": "alice", "setup_id": cbot::bot_setup_id(&link::generate_code()) }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(create(carol_t.clone()).await.0, StatusCode::CONFLICT, "name taken");
    let (status, _) = crate::audit_tests::join_as(&w.app, "fake_bot", "whatever").await;
    assert_ne!(status, StatusCode::OK);
}

#[tokio::test]
async fn switching_off_refuses_every_bot_request_and_deletes_nothing() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first], RSR, 1);
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    let read = format!("/api/channels/{}/messages", w.first);
    assert_eq!(send(&w.app, "GET", &read, Some(&bot.token), None).await.0, StatusCode::OK);
    // The owner turns bots off: refused, REST and socket alike.
    assert_eq!(skwod_switch(&w, false, 2).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "GET", &read, Some(&bot.token), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "GET", "/api/auth/me", Some(&bot.token), None).await.0, StatusCode::FORBIDDEN);
    assert!(crate::bots::session_gate(&w.state, &bot.id, &axum::http::Method::GET, "/api/ws").await.is_err());
    // …and back on: the same bot works again (nothing was deleted).
    assert_eq!(skwod_switch(&w, true, 3).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "GET", &read, Some(&bot.token), None).await.0, StatusCode::OK);
    // The host switch off does the same for every skwod.
    assert_eq!(host_switch(&w, false).await, StatusCode::OK);
    assert_eq!(send(&w.app, "GET", &read, Some(&bot.token), None).await.0, StatusCode::FORBIDDEN);
    let (_, list) = send(&w.app, "GET", &format!("/api/servers/{}/bots", w.server), Some(&carol_t), None).await;
    assert_eq!(list["bots"].as_array().unwrap().len(), 1);
    assert_eq!(list["host_enabled"], false);
}

/// "Last seen" is a note for the bot's manager: a database that cannot be written just now does
/// not keep the bot out, and a bot seen a moment ago does not even wait for it.
#[tokio::test]
async fn a_bot_is_served_while_another_connection_holds_the_write_lock() {
    let state = crate::tests::test_state_concurrent().await;
    if !crate::state::is_sqlite(&state.db) {
        eprintln!("SKIP: only SQLite has one write lock for the whole database");
        return;
    }
    let w = enabled(world_on(state).await).await;
    let (_, carol_t, _, _) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let seen = || async { sqlx::query_scalar::<_, Option<i64>>("SELECT last_seen_at FROM bots WHERE user_id = $1").bind(&bot.id).fetch_one(&w.state.db).await.unwrap() };
    let me = || async { send(&w.app, "GET", "/api/auth/me", Some(&bot.token), None).await.0 };
    let set = |at: i64| sqlx::query("UPDATE bots SET last_seen_at = $1 WHERE user_id = $2").bind(at).bind(&bot.id).execute(&w.state.db);

    // Seen seconds ago: nothing to write, so nothing to wait for.
    let recent = now_ms() - 20_000;
    set(recent).await.unwrap();
    let lock = crate::state::begin_write(&w.state.db).await.unwrap();
    let started = std::time::Instant::now();
    assert_eq!(me().await, StatusCode::OK, "not due");
    assert!(started.elapsed() < std::time::Duration::from_secs(4), "it waited for the lock: {:?}", started.elapsed());
    lock.rollback().await.unwrap();
    assert_eq!(seen().await, Some(recent));

    // Due, and it cannot be written: served all the same.
    let long_ago = now_ms() - 61_000;
    set(long_ago).await.unwrap();
    let lock = crate::state::begin_write(&w.state.db).await.unwrap();
    assert_eq!(me().await, StatusCode::OK, "due");
    // What refuses a bot still does: this is no route of a bot's.
    assert_eq!(send(&w.app, "GET", "/api/auth/users", Some(&bot.token), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(seen().await, Some(long_ago), "(it could not be written)");
    // That was found out a moment ago: this request does not wait to find out again.
    let started = std::time::Instant::now();
    assert_eq!(me().await, StatusCode::OK);
    assert!(started.elapsed() < std::time::Duration::from_secs(4), "it waited again: {:?}", started.elapsed());
    lock.rollback().await.unwrap();
    // The next request after the pause writes it.
    w.state.touch_failed_at.fetch_sub(crate::auth::TOUCH_PAUSE_MS, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(me().await, StatusCode::OK);
    assert!(seen().await.unwrap() > long_ago);
}

/// What refuses a bot is read, never written: a locked database lets none of them in, and none
/// waits for it.
#[tokio::test]
async fn a_bot_that_is_off_or_gone_is_refused_under_a_lock() {
    let state = crate::tests::test_state_concurrent().await;
    if !crate::state::is_sqlite(&state.db) {
        eprintln!("SKIP: only SQLite has one write lock for the whole database");
        return;
    }
    let w = enabled(world_on(state).await).await;
    let (_, carol_t, _, _) = person(&w, "carol").await;
    let off = make_bot(&w, &carol_t, "off_bot").await;
    let deleted = make_bot(&w, &carol_t, "deleted_bot").await;
    let orphan = make_bot(&w, &carol_t, "orphan_bot").await;
    assert_eq!(send(&w.app, "DELETE", &format!("/api/bots/{}", deleted.id), Some(&carol_t), None).await.0, StatusCode::OK);
    sqlx::query("DELETE FROM bots WHERE user_id = $1").bind(&orphan.id).execute(&w.state.db).await.unwrap();
    sqlx::query("UPDATE bots SET last_seen_at = 1000").execute(&w.state.db).await.unwrap();
    for (skwod, host) in [(false, true), (true, false)] {
        // Off by the skwod's owner, then by the host.
        assert_eq!(skwod_switch(&w, skwod, if skwod { 3 } else { 2 }).await.0, StatusCode::OK);
        assert_eq!(host_switch(&w, host).await, StatusCode::OK);
        let lock = crate::state::begin_write(&w.state.db).await.unwrap();
        let started = std::time::Instant::now();
        let mut answers = Vec::new();
        for bot in [&off, &deleted, &orphan] {
            answers.push(send(&w.app, "GET", "/api/auth/me", Some(&bot.token), None).await.0);
        }
        assert_eq!(answers, [StatusCode::FORBIDDEN, StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN], "{skwod} {host}");
        assert!(started.elapsed() < std::time::Duration::from_secs(4), "{:?}", started.elapsed());
        lock.rollback().await.unwrap();
    }
}

// ---- setup ----

#[tokio::test]
async fn a_setup_code_is_single_use_short_lived_and_the_host_holds_only_its_hash() {
    let w = enabled_world().await;
    let (_, carol_t, _, _) = person(&w, "carol").await;
    let code = link::generate_code();
    let (_, res) = send(&w.app, "POST", &format!("/api/servers/{}/bots", w.server), Some(&carol_t), Some(json!({ "username": "echo_bot", "setup_id": cbot::bot_setup_id(&code) }))).await;
    let bot_id = res["bot_id"].as_str().unwrap().to_string();
    // The host stores no code: nothing in the bots row equals it.
    let stored: Option<String> = sqlx::query_scalar("SELECT setup_id FROM bots WHERE user_id = $1").bind(&bot_id).fetch_one(&w.state.db).await.unwrap();
    assert_ne!(stored.as_deref(), Some(code.as_str()));
    // Wrong id: refused. Right id: once.
    assert_eq!(send(&w.app, "POST", "/api/bots/register", None, Some(json!({ "setup_id": cbot::bot_setup_id(&link::generate_code()) }))).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&w.app, "POST", "/api/bots/register", None, Some(json!({ "setup_id": "not hex" }))).await.0, StatusCode::UNAUTHORIZED);
    let (status, reg) = send(&w.app, "POST", "/api/bots/register", None, Some(json!({ "setup_id": cbot::bot_setup_id(&code) }))).await;
    assert_eq!(status, StatusCode::OK, "{reg}");
    assert_eq!(send(&w.app, "POST", "/api/bots/register", None, Some(json!({ "setup_id": cbot::bot_setup_id(&code) }))).await.0, StatusCode::UNAUTHORIZED);
    // A bot cannot sign in with a password, or link a second device.
    let username = reg["username"].as_str().unwrap();
    assert_eq!(send(&w.app, "POST", "/api/auth/login", None, Some(json!({ "username": username, "password": "!" }))).await.0, StatusCode::UNAUTHORIZED);
    let token = reg["token"].as_str().unwrap();
    let mut store = SignalStore::generate();
    let (body, _) = keys(&mut store);
    register(&w.app, token, body).await;
    let mut second = SignalStore::generate();
    let (body, _) = keys(&mut second);
    assert_ne!(send(&w.app, "POST", "/api/e2ee/devices/register", Some(token), Some(body)).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "POST", "/api/e2ee/link-requests", Some(token), Some(json!({}))).await.0, StatusCode::FORBIDDEN);
    // An expired setup cannot be used.
    let code2 = link::generate_code();
    let (_, res) = send(&w.app, "POST", &format!("/api/servers/{}/bots", w.server), Some(&carol_t), Some(json!({ "username": "late_bot", "setup_id": cbot::bot_setup_id(&code2) }))).await;
    sqlx::query("UPDATE bots SET setup_expires_at = 1 WHERE user_id = $1").bind(res["bot_id"].as_str().unwrap()).execute(&w.state.db).await.unwrap();
    assert_eq!(send(&w.app, "POST", "/api/bots/register", None, Some(json!({ "setup_id": cbot::bot_setup_id(&code2) }))).await.0, StatusCode::UNAUTHORIZED);
    // …but its creator can issue a new one while it never registered.
    let code3 = link::generate_code();
    let (status, _) = send(&w.app, "POST", &format!("/api/bots/{}/setup", res["bot_id"].as_str().unwrap()), Some(&carol_t), Some(json!({ "setup_id": cbot::bot_setup_id(&code3) }))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&w.app, "POST", &format!("/api/bots/{bot_id}/setup"), Some(&carol_t), Some(json!({ "setup_id": cbot::bot_setup_id(&code3) }))).await;
    assert_eq!(status, StatusCode::CONFLICT, "a registered bot is not set up twice");
}

// ---- approvals and the permission intersection ----

#[tokio::test]
async fn an_approval_must_be_the_creators_for_the_bots_key_and_channels_the_creator_reads() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let (_, dave_t, dave_s, _) = person(&w, "dave").await;
    let private = text_channel(&w).await;
    deny_user(&w.app, &w.owner_t, &private, &carol, perms::READ_MESSAGES).await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    // Someone else (even the owner) cannot approve carol's bot.
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first], RSR, 1);
    assert_eq!(approve(&w, &bot, &a, &dave_s, &dave_t).await.0, StatusCode::FORBIDDEN);
    assert_eq!(approve(&w, &bot, &a, &w.owner_store, &w.owner_t).await.0, StatusCode::FORBIDDEN);
    // Signed by a key that is not carol's device.
    assert_eq!(approve(&w, &bot, &a, &SignalStore::generate(), &carol_t).await.0, StatusCode::BAD_REQUEST);
    // For another key than the bot's device.
    let mut other = a.clone();
    other.bot_identity_key = SignalStore::generate().identity_key();
    assert_eq!(approve(&w, &bot, &other, &carol_s, &carol_t).await.0, StatusCode::CONFLICT);
    // A channel carol cannot read; management bits; the feed or voice.
    let a2 = approval(&w, &bot, &carol, &carol_d, &[&w.first, &private], RSR, 1);
    assert_eq!(approve(&w, &bot, &a2, &carol_s, &carol_t).await.0, StatusCode::FORBIDDEN);
    let mut a3 = a.clone();
    a3.permissions |= perms::MANAGE_MESSAGES as u32;
    assert_eq!(approve(&w, &bot, &a3, &carol_s, &carol_t).await.0, StatusCode::BAD_REQUEST);
    let (_, vc) = send(&w.app, "POST", &format!("/api/servers/{}/channels", w.server), Some(&w.owner_t), Some(json!({ "name_ciphertext": b64(b"v"), "type": "voice" }))).await;
    let a4 = approval(&w, &bot, &carol, &carol_d, &[vc["channel_id"].as_str().unwrap()], RSR, 1);
    assert_eq!(approve(&w, &bot, &a4, &carol_s, &carol_t).await.0, StatusCode::BAD_REQUEST);
    // The real one.
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    // A replayed or older approval cannot replace it.
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::CONFLICT);
    // Listed for members with the signature; last seen for managers only.
    let (_, list) = send(&w.app, "GET", &format!("/api/servers/{}/bots", w.server), Some(&dave_t), None).await;
    let b = &list["bots"][0];
    assert_eq!(b["approval"]["seq"], 1);
    assert_eq!(b["identity_key"], b64(&bot.store.identity_key()));
    assert!(b["last_seen_at"].is_null());
}

#[tokio::test]
async fn a_bots_permissions_are_its_grant_and_its_creators_and_the_bot_maximum() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let second = text_channel(&w).await;
    let third = text_channel(&w).await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    // Before any approval: nothing anywhere.
    assert_eq!(bot_perms(&w, &bot.id, Some(&w.first)).await, 0);
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first, &second], cbot::BOT_READ | cbot::BOT_SEND, 1);
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    let p = bot_perms(&w, &bot.id, Some(&w.first)).await;
    assert_eq!(p, perms::READ_MESSAGES | perms::SEND_MESSAGES);
    assert_eq!(bot_perms(&w, &bot.id, Some(&third)).await, 0, "not in the signed list");
    // Roles never count: even an Administrator role adds nothing.
    let (_, role) = send(&w.app, "POST", &format!("/api/servers/{}/roles", w.server), Some(&w.owner_t), Some(json!({ "name_ciphertext": b64(b"r"), "permissions": perms::ADMINISTRATOR, "position": 1 }))).await;
    let (status, _) = send(&w.app, "PUT", &format!("/api/servers/{}/members/{}/roles/{}", w.server, bot.id, role["role_id"].as_str().unwrap()), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bot_perms(&w, &bot.id, Some(&w.first)).await, perms::READ_MESSAGES | perms::SEND_MESSAGES);
    assert_eq!(bot_perms(&w, &bot.id, Some(&third)).await, 0);
    // The creator loses `second`: the bot loses it at once, on the host, in the key directory too.
    deny_user(&w.app, &w.owner_t, &second, &carol, perms::READ_MESSAGES).await;
    assert_eq!(bot_perms(&w, &bot.id, Some(&second)).await & perms::READ_MESSAGES, 0);
    assert_eq!(send(&w.app, "GET", &format!("/api/channels/{second}/messages"), Some(&bot.token), None).await.0, StatusCode::FORBIDDEN);
    let (_, devs) = send(&w.app, "GET", &format!("/api/e2ee/member-devices?server_id={}&channel_id={second}&need=read", w.server), Some(&w.owner_t), None).await;
    assert!(!devs["devices"].as_array().unwrap().iter().any(|d| d["user_id"] == bot.id.as_str()), "{devs}");
    // …and in `first` the bot reads, writes and is listed as a reader.
    let (status, res) = post_as(&w.app, &bot.token, &w.first, &bot.device).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    // Narrowing to nothing works even with bots off; widening does not.
    assert_eq!(skwod_switch(&w, false, 2).await.0, StatusCode::OK);
    let wide = approval(&w, &bot, &carol, &carol_d, &[&w.first, &third], RSR, 2);
    assert_eq!(approve(&w, &bot, &wide, &carol_s, &carol_t).await.0, StatusCode::CONFLICT);
    let none = approval(&w, &bot, &carol, &carol_d, &[], cbot::BOT_READ, 3);
    assert_eq!(approve(&w, &bot, &none, &carol_s, &carol_t).await.0, StatusCode::OK);
    assert_eq!(bot_perms(&w, &bot.id, Some(&w.first)).await, 0);
}

#[tokio::test]
async fn a_bot_is_refused_everything_outside_its_channels() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first], RSR, 1);
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    let t = Some(bot.token.as_str());
    for (method, path, body) in [
        ("GET", "/api/users/lookup?username=carol".to_string(), None),
        ("POST", "/api/dms".to_string(), Some(json!({ "participant_ids": [carol] }))),
        ("POST", format!("/api/servers/{}/invites", w.server), Some(json!({ "kind": "token" }))),
        ("POST", "/api/servers".to_string(), Some(json!({ "name_ciphertext": b64(b"x") }))),
        ("PUT", "/api/profiles/me/status".to_string(), Some(json!({ "status": "online" }))),
        ("POST", format!("/api/channels/{}/voice-token", w.first), Some(json!({}))),
        ("POST", "/api/push/register".to_string(), Some(json!({}))),
        ("POST", format!("/api/servers/{}/bots", w.server), Some(json!({ "username": "x_bot", "setup_id": "0".repeat(32) }))),
        ("DELETE", format!("/api/channels/{}/messages", w.first), None),
        ("POST", "/api/auth/password".to_string(), Some(json!({ "current_password": "!", "new_password": "xxxxxxxxxx" }))),
    ] {
        let (status, res) = send(&w.app, method, &path, t, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {res}");
    }
    // Members cannot open a direct message with a bot either.
    let (status, _) = send(&w.app, "POST", "/api/dms", Some(&carol_t), Some(json!({ "participant_ids": [bot.id] }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A bot sees no one's presence.
    let (_, members) = send(&w.app, "GET", &format!("/api/servers/{}/members", w.server), t, None).await;
    assert!(members["members"].as_array().unwrap().iter().all(|m| m["status"] == "offline"));
    // The host's own rate limit: at most 5 messages in 5 seconds in one channel.
    let mut refused = false;
    for _ in 0..8 {
        if post_as(&w.app, &bot.token, &w.first, &bot.device).await.0 == StatusCode::TOO_MANY_REQUESTS {
            refused = true;
        }
    }
    assert!(refused, "a flooding bot is slowed down by the host");
}

#[tokio::test]
async fn older_apps_never_see_a_bot_in_member_lists() {
    let w = enabled_world().await;
    let (_, carol_t, _, _) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let members = |t: String| {
        let app = w.app.clone();
        let server = w.server.clone();
        async move { send(&app, "GET", &format!("/api/servers/{server}/members"), Some(&t), None).await.1 }
    };
    let has_bot = |v: &Value, key: &str| v[key].as_array().unwrap().iter().any(|m| m["user_id"] == bot.id.as_str());
    // An app that did not say it understands bots: no bot in either list.
    assert!(!has_bot(&members(w.owner_t.clone()).await, "members"));
    let (_, devs) = send(&w.app, "GET", &format!("/api/e2ee/member-devices?server_id={}", w.server), Some(&w.owner_t), None).await;
    assert!(!has_bot(&devs, "devices"));
    // It says so: the bot is listed, flagged.
    let (status, _) = send(&w.app, "PUT", "/api/auth/capabilities", Some(&w.owner_t), Some(json!({ "capabilities": ["bots", "nonsense"] }))).await;
    assert_eq!(status, StatusCode::OK);
    let list = members(w.owner_t.clone()).await;
    let b = list["members"].as_array().unwrap().iter().find(|m| m["user_id"] == bot.id.as_str()).unwrap().clone();
    assert_eq!(b["kind"], "bot");
    let (_, devs) = send(&w.app, "GET", &format!("/api/e2ee/member-devices?server_id={}", w.server), Some(&w.owner_t), None).await;
    let d = devs["devices"].as_array().unwrap().iter().find(|d| d["user_id"] == bot.id.as_str()).unwrap().clone();
    assert_eq!(d["bot"], true);
    // A rotated token keeps what its app said.
    let (status, rotated) = send(&w.app, "POST", "/api/auth/rotate", Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    assert!(has_bot(&members(rotated["token"].as_str().unwrap().to_string()).await, "members"));
}

// ---- removal ----

#[tokio::test]
async fn removing_a_bot_or_its_creator_wipes_the_bots_access() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let (_, dave_t, _, _) = person(&w, "dave").await;
    let b1 = make_bot(&w, &carol_t, "one_bot").await;
    let b2 = make_bot(&w, &carol_t, "two_bot").await;
    let b3 = make_bot(&w, &carol_t, "three_bot").await;
    for b in [&b1, &b2, &b3] {
        let a = approval(&w, b, &carol, &carol_d, &[&w.first], RSR, 1);
        assert_eq!(approve(&w, b, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    }
    // A member who is neither creator nor owner cannot remove it.
    assert_eq!(send(&w.app, "DELETE", &format!("/api/bots/{}", b1.id), Some(&dave_t), None).await.0, StatusCode::FORBIDDEN);
    // The creator removes one: its session is dead, its account gone.
    assert_eq!(send(&w.app, "DELETE", &format!("/api/bots/{}", b1.id), Some(&carol_t), None).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "GET", "/api/auth/me", Some(&b1.token), None).await.0, StatusCode::UNAUTHORIZED);
    // The owner kicks another (the ordinary kick works on a bot).
    let (status, res) = send(&w.app, "DELETE", &format!("/api/servers/{}/members/{}", w.server, b2.id), Some(&w.owner_t), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(send(&w.app, "GET", "/api/auth/me", Some(&b2.token), None).await.0, StatusCode::UNAUTHORIZED);
    // The creator leaves: their remaining bot goes with them.
    let (status, _) = send(&w.app, "DELETE", &format!("/api/servers/{}/members/{carol}", w.server), Some(&carol_t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(send(&w.app, "GET", "/api/auth/me", Some(&b3.token), None).await.0, StatusCode::UNAUTHORIZED);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE kind = 'bot'").fetch_one(&w.state.db).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn an_orphaned_bot_account_is_refused_everything() {
    let w = enabled_world().await;
    let (_, carol_t, _, _) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    sqlx::query("DELETE FROM bots WHERE user_id = $1").bind(&bot.id).execute(&w.state.db).await.unwrap();
    assert_eq!(send(&w.app, "GET", "/api/auth/me", Some(&bot.token), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "GET", &format!("/api/channels/{}/messages", w.first), Some(&bot.token), None).await.0, StatusCode::FORBIDDEN);
    assert!(crate::structure::effective_permissions(&w.state, &w.server, &bot.id, Some(&w.first)).await.is_err());
}

#[tokio::test]
async fn deleting_the_skwod_or_the_creators_account_takes_the_bots() {
    let w = enabled_world().await;
    let (_, carol_t, _, _) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let p = proof(&w.owner_store, "delete-server", &w.owner, &w.server, b"");
    let (status, res) = send_proved(&w.app, "DELETE", &format!("/api/servers/{}", w.server), &w.owner_t, None, &p).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE id = $1").bind(&bot.id).fetch_one(&w.state.db).await.unwrap();
    assert_eq!(left, 0);
}

// ---- review fixes ----

#[tokio::test]
async fn bots_off_takes_every_permission_so_sockets_downloads_and_reader_lists_agree() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first], RSR, 1);
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    assert!(crate::ws::may_subscribe(&w.state, &bot.id, &format!("channel:{}", w.first)).await.unwrap());
    let readers = |t: String| {
        let (app, server, ch) = (w.app.clone(), w.server.clone(), w.first.clone());
        async move { send(&app, "GET", &format!("/api/e2ee/member-devices?server_id={server}&channel_id={ch}&need=read"), Some(&t), None).await.1 }
    };
    let has_bot = |v: &Value| v["devices"].as_array().unwrap().iter().any(|d| d["user_id"] == bot.id.as_str());
    send(&w.app, "PUT", "/api/auth/capabilities", Some(&w.owner_t), Some(json!({ "capabilities": ["bots"] }))).await;
    assert!(has_bot(&readers(w.owner_t.clone()).await));
    // The owner turns bots off: no permission anywhere, so a socket cannot re-subscribe, a blob
    // cannot be fetched, and members' apps no longer see the bot as a reader (they rotate).
    assert_eq!(skwod_switch(&w, false, 2).await.0, StatusCode::OK);
    assert_eq!(bot_perms(&w, &bot.id, Some(&w.first)).await, 0);
    assert!(!crate::ws::may_subscribe(&w.state, &bot.id, &format!("channel:{}", w.first)).await.unwrap());
    assert!(!has_bot(&readers(w.owner_t.clone()).await));
    // Same for the host's switch.
    assert_eq!(skwod_switch(&w, true, 3).await.0, StatusCode::OK);
    assert!(bot_perms(&w, &bot.id, Some(&w.first)).await > 0);
    assert_eq!(host_switch(&w, false).await, StatusCode::OK);
    assert_eq!(bot_perms(&w, &bot.id, Some(&w.first)).await, 0);
    assert!(!crate::ws::may_subscribe(&w.state, &bot.id, &format!("channel:{}", w.first)).await.unwrap());
}

#[tokio::test]
async fn another_spelling_of_a_channel_is_the_same_rate_limit() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first], RSR, 1);
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    let encoded: String = w.first.bytes().map(|b| format!("%{b:02X}")).collect();
    let mut refused = false;
    for i in 0..8 {
        let ch = if i % 2 == 0 { w.first.clone() } else { encoded.clone() };
        if post_as(&w.app, &bot.token, &ch, &bot.device).await.0 == StatusCode::TOO_MANY_REQUESTS {
            refused = true;
        }
    }
    assert!(refused, "percent-encoding the channel id does not get around the per-channel limit");
}

#[tokio::test]
async fn a_refused_registration_does_not_use_the_code_up() {
    let w = enabled_world().await;
    let (_, carol_t, _, _) = person(&w, "carol").await;
    let code = link::generate_code();
    let (status, _) = send(&w.app, "POST", &format!("/api/servers/{}/bots", w.server), Some(&carol_t), Some(json!({ "username": "late_bot", "setup_id": cbot::bot_setup_id(&code) }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(skwod_switch(&w, false, 2).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "POST", "/api/bots/register", None, Some(json!({ "setup_id": cbot::bot_setup_id(&code) }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(skwod_switch(&w, true, 3).await.0, StatusCode::OK);
    assert_eq!(send(&w.app, "POST", "/api/bots/register", None, Some(json!({ "setup_id": cbot::bot_setup_id(&code) }))).await.0, StatusCode::OK);
}

#[tokio::test]
async fn orphaned_bot_accounts_are_swept() {
    let w = enabled_world().await;
    let (_, carol_t, _, _) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    sqlx::query("DELETE FROM bots WHERE user_id = $1").bind(&bot.id).execute(&w.state.db).await.unwrap();
    crate::bots::sweep_orphans(&w.state).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE id = $1").bind(&bot.id).fetch_one(&w.state.db).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn a_persons_account_can_never_be_approved_as_a_bot() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let (dave, _dave_t, dave_s, _) = person(&w, "dave").await;
    // Carol signs an "approval" naming Dave (a person) with his real device key.
    let fake = Bot { id: dave.clone(), token: String::new(), store: dave_s, device: String::new(), code: link::generate_code() };
    let a = approval(&w, &fake, &carol, &carol_d, &[&w.first], RSR, 1);
    let (status, _) = approve(&w, &fake, &a, &carol_s, &carol_t).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "only an account the host made as a bot can be approved");
    let kind: String = sqlx::query_scalar("SELECT kind FROM users WHERE id = $1").bind(&dave).fetch_one(&w.state.db).await.unwrap();
    assert_eq!(kind, "user");
    // Dave keeps his permissions.
    assert!(perms::has_permission(bot_perms(&w, &dave, Some(&w.first)).await, perms::READ_MESSAGES));
}

// ---- signing back in, owner removal (owner decisions after review) ----

async fn bot_login(w: &World, bot_id: &str, device: &str, signer: &SignalStore) -> (StatusCode, Value, String) {
    let (status, ch) = send(&w.app, "POST", "/api/bots/login/challenge", None, Some(json!({ "bot_id": bot_id }))).await;
    if status != StatusCode::OK {
        return (status, ch, String::new());
    }
    let nonce = ch["nonce"].as_str().unwrap().to_string();
    let ts = now_ms() as u64;
    let sig = b64(&signer.sign_device_op(cbot::BOT_LOGIN_OP, bot_id, &nonce, ts, b"").unwrap());
    let body = json!({ "bot_id": bot_id, "device_id": device, "nonce": nonce, "ts": ts, "signature": sig });
    let (status, res) = send(&w.app, "POST", "/api/bots/login", None, Some(body)).await;
    (status, res, nonce)
}

#[tokio::test]
async fn a_bot_signs_itself_back_in_with_its_device_key_once_per_challenge() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    // Not approved yet: no login.
    assert_eq!(bot_login(&w, &bot.id, &bot.device, &bot.store).await.0, StatusCode::UNAUTHORIZED);
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first], RSR, 1);
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    // Its session runs out (idle or a year).
    sqlx::query("UPDATE sessions SET expires_at = 1 WHERE user_id = $1").bind(&bot.id).execute(&w.state.db).await.unwrap();
    assert_eq!(send(&w.app, "GET", "/api/auth/me", Some(&bot.token), None).await.0, StatusCode::UNAUTHORIZED);
    // It signs back in: a session bound to its device, no new code, no new approval.
    let (status, res, nonce) = bot_login(&w, &bot.id, &bot.device, &bot.store).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let token = res["token"].as_str().unwrap().to_string();
    assert_eq!(send(&w.app, "GET", &format!("/api/channels/{}/messages", w.first), Some(&token), None).await.0, StatusCode::OK);
    // The same answer again (replay): refused.
    let ts = now_ms() as u64;
    let sig = b64(&bot.store.sign_device_op(cbot::BOT_LOGIN_OP, &bot.id, &nonce, ts, b"").unwrap());
    let replay = json!({ "bot_id": bot.id, "device_id": bot.device, "nonce": nonce, "ts": ts, "signature": sig });
    assert_eq!(send(&w.app, "POST", "/api/bots/login", None, Some(replay)).await.0, StatusCode::UNAUTHORIZED);
    // Another key: refused (and the challenge is used up).
    assert_eq!(bot_login(&w, &bot.id, &bot.device, &SignalStore::generate()).await.0, StatusCode::UNAUTHORIZED);
    // Bots off: refused.
    assert_eq!(skwod_switch(&w, false, 2).await.0, StatusCode::OK);
    assert_ne!(bot_login(&w, &bot.id, &bot.device, &bot.store).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_persons_account_can_never_use_the_bot_login() {
    let w = enabled_world().await;
    let (dave, _dave_t, dave_s, dave_d) = person(&w, "dave").await;
    let (status, _, _) = bot_login(&w, &dave, &dave_d, &dave_s).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = bot_login(&w, &w.owner, &w.owner_dev, &w.owner_store).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_owner_removes_someone_elses_bot_only_with_a_signed_statement() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first], RSR, 1);
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    // A bare DELETE from the owner (an older app): refused.
    assert_eq!(send(&w.app, "DELETE", &format!("/api/bots/{}", bot.id), Some(&w.owner_t), None).await.0, StatusCode::UPGRADE_REQUIRED);
    let st = OwnerStatement {
        v: link::OWNER_STATEMENT_V1,
        kind: cbot::STATEMENT_BOT_REMOVED.into(),
        server_id: w.server.clone(),
        object: bot.id.clone(),
        body: cbot::bot_removed_body(1),
        seq: 1,
        at: now_ms(),
        device_id: w.owner_dev.clone(),
    };
    let p = proof(&w.owner_store, cbot::STATEMENT_BOT_REMOVED, &w.owner, &w.server, &st.message());
    let (status, res) = send_proved(&w.app, "DELETE", &format!("/api/bots/{}", bot.id), &w.owner_t, Some(statement_wire(&st, &w.owner_store)), &p).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    // The statement is kept for members.
    let (_, list) = send(&w.app, "GET", &format!("/api/servers/{}/statements?kind=bot-removed", w.server), Some(&carol_t), None).await;
    assert_eq!(list["statements"][0]["object"], bot.id.as_str());
    assert_eq!(send(&w.app, "GET", "/api/auth/me", Some(&bot.token), None).await.0, StatusCode::UNAUTHORIZED);
}

/// A request from address `ip` (the host sees no proxy here, so this is the caller's key).
async fn send_from(app: &Router, ip: [u8; 4], path: &str, body: Value) -> (StatusCode, Value) {
    use tower::ServiceExt;
    let mut req = axum::http::Request::builder().method("POST").uri(path).header("content-type", "application/json").body(axum::body::Body::from(body.to_string())).unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((ip, 4000))));
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn someone_spamming_a_bots_challenges_never_locks_the_real_bot_out() {
    let w = enabled_world().await;
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first], RSR, 1);
    assert_eq!(approve(&w, &bot, &a, &carol_s, &carol_t).await.0, StatusCode::OK);
    // An attacker at another address asks for this bot's challenges and sends bad answers, from
    // many addresses, until each of its own allowances runs out.
    for i in 0..30u8 {
        let ip = [203, 0, 113, i % 3];
        let (status, ch) = send_from(&w.app, ip, "/api/bots/login/challenge", json!({ "bot_id": bot.id })).await;
        if status == StatusCode::OK {
            let bad = json!({ "bot_id": bot.id, "device_id": bot.device, "nonce": ch["nonce"], "ts": now_ms(), "signature": b64(&[1u8; 64]) });
            assert_ne!(send_from(&w.app, ip, "/api/bots/login", bad).await.0, StatusCode::OK);
        }
    }
    // The real bot, from its own address, still signs in.
    let me = [198, 51, 100, 7];
    let (status, ch) = send_from(&w.app, me, "/api/bots/login/challenge", json!({ "bot_id": bot.id })).await;
    assert_eq!(status, StatusCode::OK, "{ch}");
    let nonce = ch["nonce"].as_str().unwrap().to_string();
    let ts = now_ms() as u64;
    let sig = b64(&bot.store.sign_device_op(cbot::BOT_LOGIN_OP, &bot.id, &nonce, ts, b"").unwrap());
    let (status, res) = send_from(&w.app, me, "/api/bots/login", json!({ "bot_id": bot.id, "device_id": bot.device, "nonce": nonce, "ts": ts, "signature": sig })).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

// ---- hybrid post-quantum co-signatures ----

#[tokio::test]
async fn bot_approvals_and_the_bots_statement_carry_a_checked_co_signature() {
    use skwod_crypto::pq::PqSecret;
    let w = world().await;
    assert_eq!(host_switch(&w, true).await, StatusCode::OK);
    // The owner's statement: a co-signature by another key is refused, theirs is stored.
    let owner_pq = crate::pq_tests::enroll(&w.app, &w.owner_t, &w.owner_store, &w.owner, &w.owner_dev).await;
    let st = statement(&w, true, 1);
    let p = proof(&w.owner_store, crate::bots::BOTS_ENABLED_OP, &w.owner, &w.server, &st.message());
    let mut wire = statement_wire(&st, &w.owner_store);
    wire["statement"]["pq_signature"] = json!(b64(&PqSecret::generate().cosign(&st.message(), &w.owner_store.identity_key())));
    assert_eq!(send_proved(&w.app, "POST", &format!("/api/servers/{}/bots/statement", w.server), &w.owner_t, Some(wire.clone()), &p).await.0, StatusCode::BAD_REQUEST);
    let co = owner_pq.cosign(&st.message(), &w.owner_store.identity_key());
    wire["statement"]["pq_signature"] = json!(b64(&co));
    let p = proof(&w.owner_store, crate::bots::BOTS_ENABLED_OP, &w.owner, &w.server, &st.message());
    let (status, res) = send_proved(&w.app, "POST", &format!("/api/servers/{}/bots/statement", w.server), &w.owner_t, Some(wire), &p).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let (_, all) = send(&w.app, "GET", &format!("/api/servers/{}/statements", w.server), Some(&w.owner_t), None).await;
    assert_eq!(all["statements"][0]["pq_signature"], b64(&co));

    // A creator's approval.
    let (carol, carol_t, carol_s, carol_d) = person(&w, "carol").await;
    let carol_pq = crate::pq_tests::enroll(&w.app, &carol_t, &carol_s, &carol, &carol_d).await;
    let bot = make_bot(&w, &carol_t, "echo_bot").await;
    let a = approval(&w, &bot, &carol, &carol_d, &[&w.first], RSR, 1);
    let with = |sig: &[u8]| {
        let creator_mac = cbot::bot_creator_mac(&bot.code, &w.server, &bot.id, &carol, &carol_s.identity_key());
        json!({
            "v": a.v, "device_id": a.device_id, "bot_identity_key": b64(&a.bot_identity_key), "channel_ids": a.channel_ids,
            "permissions": a.permissions, "seq": a.seq, "at": a.at,
            "signature": b64(&carol_s.sign_bot_approval(&a).unwrap()), "creator_mac": b64(&creator_mac), "pq_signature": b64(sig),
        })
    };
    let path = format!("/api/bots/{}/approval", bot.id);
    let other = PqSecret::generate().cosign(&a.message(), &carol_s.identity_key());
    assert_eq!(send(&w.app, "PUT", &path, Some(&carol_t), Some(with(&other))).await.0, StatusCode::BAD_REQUEST);
    let good = carol_pq.cosign(&a.message(), &carol_s.identity_key());
    let (status, res) = send(&w.app, "PUT", &path, Some(&carol_t), Some(with(&good))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let (_, list) = send(&w.app, "GET", &format!("/api/servers/{}/bots", w.server), Some(&w.owner_t), None).await;
    assert_eq!(list["bots"][0]["approval"]["pq_signature"], b64(&good));
}
