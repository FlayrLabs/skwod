//! Who may see and change who can access a channel (next version): `GET`/`PUT
//! /api/channels/:id/overrides` take the same gate, a member can never let themselves into a
//! channel, the listing marks channels closed to @everyone, and an empty override is removed.

use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};

use crate::accounts_tests::b64;
use crate::audit_tests::{hosted, member};
use crate::perms::{ADMINISTRATOR, CONNECT_VOICE, MANAGE_CHANNELS, MANAGE_ROLES, READ_MESSAGES, SEND_MESSAGES};
use crate::tests::{send, test_state};

async fn everyone_role(app: &Router, owner: &str, server: &str) -> String {
    let (_, roles) = send(app, "GET", &format!("/api/servers/{server}/roles"), Some(owner), None).await;
    roles["roles"].as_array().unwrap().iter().find(|r| r["is_default"] == true).unwrap()["role_id"].as_str().unwrap().to_string()
}

async fn new_role(app: &Router, owner: &str, server: &str, permissions: i64, position: i64) -> String {
    let (status, res) = send(app, "POST", &format!("/api/servers/{server}/roles"), Some(owner),
        Some(json!({ "name_ciphertext": b64(b"r"), "permissions": permissions, "position": position }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    res["role_id"].as_str().unwrap().to_string()
}

async fn assign(app: &Router, owner: &str, server: &str, user: &str, role: &str) {
    let (status, res) = send(app, "PUT", &format!("/api/servers/{server}/members/{user}/roles/{role}"), Some(owner), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

async fn channel(app: &Router, owner: &str, server: &str, kind: &str) -> String {
    let (status, res) = send(app, "POST", &format!("/api/servers/{server}/channels"), Some(owner),
        Some(json!({ "name_ciphertext": b64(b"c"), "type": kind }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    res["channel_id"].as_str().unwrap().to_string()
}

async fn put(app: &Router, token: &str, channel: &str, target: Value, allow: i64, deny: i64) -> StatusCode {
    let mut body = target;
    body["allow"] = json!(allow);
    body["deny"] = json!(deny);
    send(app, "PUT", &format!("/api/channels/{channel}/overrides"), Some(token), Some(body)).await.0
}

async fn can_read(app: &Router, token: &str, channel: &str) -> bool {
    send(app, "GET", &format!("/api/channels/{channel}/messages"), Some(token), None).await.0 == StatusCode::OK
}

/// A plain member (the default permissions only) can't change any override in a private channel
/// it is shut out of — not on itself, not on @everyone, not on a role it holds — and stays shut
/// out. A member who may manage channels but not roles is refused as well: the gate is Manage
/// Roles (or Administrator, or the owner), as it always was.
#[tokio::test]
async fn a_member_cannot_let_themselves_into_a_channel() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (bob_id, bob) = member(&app, &owner, &server, "bob").await;
    let (carol_id, carol) = member(&app, &owner, &server, "carol").await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let bobs_role = new_role(&app, &owner, &server, 0, 1).await;
    assign(&app, &owner, &server, &bob_id, &bobs_role).await;
    let channels_role = new_role(&app, &owner, &server, MANAGE_CHANNELS, 3).await;
    assign(&app, &owner, &server, &carol_id, &channels_role).await;

    let private = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &private, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert!(!can_read(&app, &bob, &private).await);
    assert!(!can_read(&app, &carol, &private).await);

    for (who, token) in [("plain member", &bob), ("channel manager", &carol)] {
        for (what, target) in [
            ("on themselves", json!({ "user_id": if who == "plain member" { &bob_id } else { &carol_id } })),
            ("on @everyone", json!({ "role_id": everyone })),
            ("on their own role", json!({ "role_id": if who == "plain member" { &bobs_role } else { &channels_role } })),
        ] {
            assert_eq!(put(&app, token, &private, target.clone(), READ_MESSAGES | SEND_MESSAGES, 0).await, StatusCode::FORBIDDEN, "{who} {what}");
            assert_eq!(put(&app, token, &private, target, 0, 0).await, StatusCode::FORBIDDEN, "{who} cleared an override {what}");
        }
        assert!(!can_read(&app, token, &private).await, "{who} got in");
        // Nor may they see who can.
        let (status, _) = send(&app, "GET", &format!("/api/channels/{private}/overrides"), Some(token), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who} read the overrides");
    }
    // A reader without the gate may not see them either.
    let open = channel(&app, &owner, &server, "text").await;
    assert!(can_read(&app, &bob, &open).await);
    assert_eq!(send(&app, "GET", &format!("/api/channels/{open}/overrides"), Some(&bob), None).await.0, StatusCode::FORBIDDEN);
    // Someone no longer in the skwod gets nothing about the channel.
    let (outsider_id, outsider) = member(&app, &owner, &server, "outsider").await;
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{outsider_id}"), Some(&owner), None).await.0, StatusCode::OK);
    let (status, _) = send(&app, "GET", &format!("/api/channels/{private}/overrides"), Some(&outsider), None).await;
    assert!(matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND), "{status}");
}

/// What the gate lets through: only the owner and administrators decide who reads, posts in or
/// joins a channel. A Manage Roles holder may still set other bits, on roles below its rank that
/// it does not hold — never Read, Send or Connect, never @everyone, never its own roles.
#[tokio::test]
async fn who_may_change_a_channels_access() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (admin_id, admin) = member(&app, &owner, &server, "admin").await;
    let (flat_id, flat) = member(&app, &owner, &server, "flat").await;
    let (high_id, high) = member(&app, &owner, &server, "high").await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let admin_role = new_role(&app, &owner, &server, ADMINISTRATOR, 0).await;
    assign(&app, &owner, &server, &admin_id, &admin_role).await;
    let flat_role = new_role(&app, &owner, &server, MANAGE_ROLES | MANAGE_CHANNELS | READ_MESSAGES, 0).await;
    assign(&app, &owner, &server, &flat_id, &flat_role).await;
    let high_role = new_role(&app, &owner, &server, MANAGE_ROLES | READ_MESSAGES, 5).await;
    assign(&app, &owner, &server, &high_id, &high_role).await;

    let ch = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &admin, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    let (status, res) = send(&app, "GET", &format!("/api/channels/{ch}/overrides"), Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(put(&app, &flat, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::FORBIDDEN, "rank 0 is not above @everyone");
    assert_eq!(put(&app, &high, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::FORBIDDEN, "below administrator: never @everyone");

    // A Manage Roles holder may not let themselves in: not through @everyone, not through a
    // role they hold (even one below their rank). Below them, on a role they don't hold: fine.
    let low = new_role(&app, &owner, &server, 0, 1).await;
    let other = new_role(&app, &owner, &server, 0, 2).await;
    assign(&app, &owner, &server, &high_id, &low).await;
    assert!(!can_read(&app, &high, &ch).await);
    assert_eq!(put(&app, &high, &ch, json!({ "role_id": low }), READ_MESSAGES, 0).await, StatusCode::FORBIDDEN, "through a lower role they hold");
    assert_eq!(put(&app, &high, &ch, json!({ "role_id": everyone }), 0, 0).await, StatusCode::FORBIDDEN, "reopening through @everyone");
    assert_eq!(put(&app, &high, &ch, json!({ "role_id": everyone }), READ_MESSAGES, 0).await, StatusCode::FORBIDDEN);
    assert!(!can_read(&app, &high, &ch).await);
    // Nor on anyone else: below administrator, no override touches Read, Send or Connect at all.
    assert_eq!(put(&app, &high, &ch, json!({ "role_id": other }), READ_MESSAGES, 0).await, StatusCode::FORBIDDEN);
    // Other bits, on a role below them they don't hold, still work.
    assert_eq!(put(&app, &high, &ch, json!({ "role_id": other }), 0, crate::perms::ADD_REACTIONS).await, StatusCode::OK);
    // An administrator still may.
    assert_eq!(put(&app, &admin, &ch, json!({ "role_id": everyone }), 0, 0).await, StatusCode::OK);
    assert!(can_read(&app, &high, &ch).await);
}

/// A member a private channel keeps out can't write into it either — no post, no edit, no
/// attachment, no reaction — though the server's roles give them Send. A drop box (Send allowed
/// by an override on the channel) still can post.
#[tokio::test]
async fn a_member_kept_out_cannot_write_into_the_channel() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (bob_id, bob) = member(&app, &owner, &server, "bob").await;
    let (_carol_id, carol) = member(&app, &owner, &server, "carol").await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let ch = channel(&app, &owner, &server, "text").await;
    // While bob reads, he posts.
    let post = |token: String| {
        let (app, path) = (app.clone(), format!("/api/channels/{ch}/messages"));
        async move { send(&app, "POST", &path, Some(&token), Some(json!({ "ciphertext": b64(b"x") }))).await }
    };
    let (status, mine) = post(bob.clone()).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    let mine = mine["message_id"].as_str().unwrap().to_string();
    let (status, owners) = post(owner.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let owners = owners["message_id"].as_str().unwrap().to_string();

    // Private, carol chosen, bob not.
    let grant = READ_MESSAGES | SEND_MESSAGES | crate::perms::ADD_REACTIONS | crate::perms::ATTACH_FILES;
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    let (_, me) = send(&app, "GET", "/api/auth/me", Some(&carol), None).await;
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": me["user_id"] }), grant, 0).await, StatusCode::OK);
    assert_eq!(post(carol.clone()).await.0, StatusCode::OK);
    assert_eq!(post(bob.clone()).await.0, StatusCode::FORBIDDEN, "posted into a channel he can't read");
    assert_eq!(send(&app, "PATCH", &format!("/api/messages/{mine}"), Some(&bob), Some(json!({ "ciphertext": b64(b"y") }))).await.0, StatusCode::FORBIDDEN, "edited");
    let (status, _) = send(&app, "POST", &format!("/api/messages/{owners}/reactions"), Some(&bob), Some(json!({ "emoji_hash": "h", "emoji_ciphertext": b64(b"e") }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "reacted");

    // A deliberate drop box for bob: Send allowed on the channel. He may post, still not read.
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": bob_id }), SEND_MESSAGES, 0).await, StatusCode::OK);
    assert_eq!(post(bob.clone()).await.0, StatusCode::OK);
    assert!(!can_read(&app, &bob, &ch).await);
}

/// `GET /overrides` answers with what `PUT` stored: roles (default first) and members, with their
/// bits; an empty override is removed rather than stored; a member who left is not listed.
#[tokio::test]
async fn overrides_read_back_and_empty_ones_go() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (bob_id, _bob) = member(&app, &owner, &server, "bob").await;
    let (carol_id, carol) = member(&app, &owner, &server, "carol").await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let readers = new_role(&app, &owner, &server, 0, 1).await;
    let ch = channel(&app, &owner, &server, "text").await;
    let path = format!("/api/channels/{ch}/overrides");

    let (status, res) = send(&app, "GET", &path, Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(res["channel_id"], ch.as_str());
    assert_eq!(res["overrides"].as_array().unwrap().len(), 0);

    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": bob_id }), READ_MESSAGES, 0).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": readers }), READ_MESSAGES | SEND_MESSAGES, 0).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": carol_id }), READ_MESSAGES, 0).await, StatusCode::OK);
    let (_, res) = send(&app, "GET", &path, Some(&owner), None).await;
    let list = res["overrides"].as_array().unwrap();
    assert_eq!(list.len(), 4, "{res}");
    assert_eq!((list[0]["role_id"].as_str(), list[0]["is_default"].as_bool(), list[0]["deny"].as_i64()), (Some(everyone.as_str()), Some(true), Some(READ_MESSAGES)));
    assert_eq!((list[1]["role_id"].as_str(), list[1]["allow"].as_i64()), (Some(readers.as_str()), Some(READ_MESSAGES | SEND_MESSAGES)));
    let users: Vec<&str> = list[2..].iter().map(|o| o["user_id"].as_str().unwrap()).collect();
    assert!(users.contains(&bob_id.as_str()) && users.contains(&carol_id.as_str()), "{users:?}");

    // Replacing one keeps a single row; allowing and denying nothing removes it.
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": bob_id }), READ_MESSAGES | SEND_MESSAGES, 0).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": readers }), 0, 0).await, StatusCode::OK);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1").bind(&ch).fetch_one(&state.db).await.unwrap();
    assert_eq!(rows, 3);
    // Carol leaves: her override no longer applies to anyone and is not listed.
    let (status, _) = send(&app, "DELETE", &format!("/api/servers/{server}/members/{carol_id}"), Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK);
    let _ = carol;
    let (_, res) = send(&app, "GET", &path, Some(&owner), None).await;
    let list = res["overrides"].as_array().unwrap();
    assert_eq!(list.len(), 2, "{res}");
    assert_eq!(list[1]["user_id"].as_str(), Some(bob_id.as_str()));
    assert_eq!(list[1]["allow"].as_i64(), Some(READ_MESSAGES | SEND_MESSAGES));
}

/// The channel listing marks a channel closed to @everyone (`restricted`): a text channel whose
/// default-role override denies Read, a voice channel whose override denies Read and Connect.
/// Allowing it back in the same override, or denying only Send, is not restricted.
#[tokio::test]
async fn the_listing_marks_restricted_channels() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, general) = hosted(&state).await;
    let (bob_id, bob) = member(&app, &owner, &server, "bob").await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let private = channel(&app, &owner, &server, "text").await;
    let quiet = channel(&app, &owner, &server, "text").await;
    let voice = channel(&app, &owner, &server, "voice").await;
    let half_voice = channel(&app, &owner, &server, "voice").await;
    assert_eq!(put(&app, &owner, &private, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &private, json!({ "user_id": bob_id }), READ_MESSAGES, 0).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &quiet, json!({ "role_id": everyone }), 0, SEND_MESSAGES).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &voice, json!({ "role_id": everyone }), 0, READ_MESSAGES | CONNECT_VOICE).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &half_voice, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);

    let (status, res) = send(&app, "GET", &format!("/api/servers/{server}/channels"), Some(&bob), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let restricted = |id: &str| res["channels"].as_array().unwrap().iter().find(|c| c["channel_id"] == id).unwrap()["restricted"].as_bool();
    assert_eq!(restricted(&private), Some(true));
    assert_eq!(restricted(&voice), Some(true));
    assert_eq!(restricted(&general), Some(false));
    assert_eq!(restricted(&quiet), Some(false));
    assert_eq!(restricted(&half_voice), Some(false), "a voice channel anyone may still join is not closed");

    assert!(crate::structure::closed_to_everyone("text", 0, READ_MESSAGES));
    assert!(!crate::structure::closed_to_everyone("text", READ_MESSAGES, READ_MESSAGES), "allowed back in the same override");
    assert!(!crate::structure::closed_to_everyone("voice", 0, CONNECT_VOICE));
}

/// Overrides per channel are bounded (`MAX_CHANNEL_OVERRIDES`): clients plan access from the
/// whole list and refuse a longer one, so the host never holds more. Replacing or removing one
/// at the limit still works.
#[tokio::test]
async fn overrides_per_channel_are_capped() {
    use crate::structure::MAX_CHANNEL_OVERRIDES;
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (bob_id, _) = member(&app, &owner, &server, "bob").await;
    let (carol_id, _) = member(&app, &owner, &server, "carol").await;
    let filler = new_role(&app, &owner, &server, 0, 1).await;
    let ch = channel(&app, &owner, &server, "text").await;
    for _ in 0..MAX_CHANNEL_OVERRIDES - 1 {
        sqlx::query("INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ($1, $2, $3, NULL, 0, 64, 0, 0)")
            .bind(crate::state::new_id())
            .bind(&ch)
            .bind(&filler)
            .execute(&state.db)
            .await
            .unwrap();
    }
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": bob_id }), READ_MESSAGES, 0).await, StatusCode::OK, "the last one fits");
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": carol_id }), READ_MESSAGES, 0).await, StatusCode::BAD_REQUEST, "one more is refused");
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": bob_id }), READ_MESSAGES | SEND_MESSAGES, 0).await, StatusCode::OK, "replacing at the limit");
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1").bind(&ch).fetch_one(&state.db).await.unwrap();
    assert_eq!(rows, MAX_CHANNEL_OVERRIDES, "a refused write leaves the rest as it was");
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": bob_id }), 0, 0).await, StatusCode::OK, "removing at the limit");
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": carol_id }), READ_MESSAGES, 0).await, StatusCode::OK);
}

/// The security review's case, on the host: bob holds the chosen role (Read + Send allowed) but
/// a user override keeps him out. With Read alone denied he is a drop-box sender and is shown the
/// readers' devices; with Send denied as well (what the core's "Selected" writes) he gets 403.
#[tokio::test]
async fn a_member_kept_out_of_a_private_channel_is_not_shown_its_readers() {
    use crate::accounts_tests::first_device;
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    first_device(&app, &owner).await;
    let (bob_id, bob) = member(&app, &owner, &server, "bob").await;
    first_device(&app, &bob).await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let mods = new_role(&app, &owner, &server, 0, 1).await;
    assign(&app, &owner, &server, &bob_id, &mods).await;
    let ch = channel(&app, &owner, &server, "text").await;
    let grant = READ_MESSAGES | SEND_MESSAGES | crate::perms::ADD_REACTIONS | crate::perms::ATTACH_FILES;
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": mods }), grant, 0).await, StatusCode::OK);
    let readers = format!("/api/e2ee/member-devices?server_id={server}&channel_id={ch}&need=read");

    // Read denied alone: the old trap — explicit Send from the role, effective Send: a drop box.
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": bob_id }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert!(!can_read(&app, &bob, &ch).await);
    assert_eq!(send(&app, "GET", &readers, Some(&bob), None).await.0, StatusCode::OK, "the trap the core must not set");

    // What the core writes: Read and Send denied. Out, and shown nothing.
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": bob_id }), 0, READ_MESSAGES | SEND_MESSAGES).await, StatusCode::OK);
    assert!(!can_read(&app, &bob, &ch).await);
    let (status, res) = send(&app, "GET", &readers, Some(&bob), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{res}");
}

/// A manager below administrator can't reach a channel's access through role assignment
/// either: not write-then-assign (an override on a role they don't hold, then taking the role),
/// not by dropping, deleting or reordering a role of theirs that carries a channel denial, not by
/// editing @everyone's base permissions, not by creating a role. The owner and administrators
/// are not affected.
#[tokio::test]
async fn a_manager_cannot_reach_a_channel_through_roles() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (mgr_id, mgr) = member(&app, &owner, &server, "mgr").await;
    let (admin_id, admin) = member(&app, &owner, &server, "admin").await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let mgr_role = new_role(&app, &owner, &server, MANAGE_ROLES | crate::perms::DEFAULT_PERMISSIONS, 5).await;
    assign(&app, &owner, &server, &mgr_id, &mgr_role).await;
    let admin_role = new_role(&app, &owner, &server, ADMINISTRATOR, 6).await;
    assign(&app, &owner, &server, &admin_id, &admin_role).await;
    let private = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &private, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert!(!can_read(&app, &mgr, &private).await);
    let role_path = |user: &str, role: &str| format!("/api/servers/{server}/members/{user}/roles/{role}");

    // 1. Write-then-assign.
    let side = new_role(&app, &mgr, &server, 0, 1).await; // creating a role assigns nobody
    assert!(!can_read(&app, &mgr, &private).await);
    assert_eq!(put(&app, &mgr, &private, json!({ "role_id": side }), READ_MESSAGES, 0).await, StatusCode::FORBIDDEN, "access on a role below them they don't hold");
    assert_eq!(send(&app, "PUT", &role_path(&mgr_id, &side), Some(&mgr), None).await.0, StatusCode::FORBIDDEN, "took the role");
    assert!(!can_read(&app, &mgr, &private).await, "got in by write-then-assign");

    // 2. Shedding a denial: a role of theirs that denies Read in an open channel.
    let open = channel(&app, &owner, &server, "text").await;
    let muzzle = new_role(&app, &owner, &server, 0, 2).await;
    assert_eq!(put(&app, &owner, &open, json!({ "role_id": muzzle }), 0, READ_MESSAGES).await, StatusCode::OK);
    assign(&app, &owner, &server, &mgr_id, &muzzle).await;
    assert!(!can_read(&app, &mgr, &open).await);
    assert_eq!(send(&app, "DELETE", &role_path(&mgr_id, &muzzle), Some(&mgr), None).await.0, StatusCode::FORBIDDEN, "dropped the role");
    assert_eq!(send(&app, "DELETE", &format!("/api/roles/{muzzle}"), Some(&mgr), None).await.0, StatusCode::FORBIDDEN, "deleted the role");
    assert_eq!(send(&app, "PATCH", &format!("/api/roles/{muzzle}"), Some(&mgr), Some(json!({ "position": 0 }))).await.0, StatusCode::FORBIDDEN, "moved the role");
    assert_eq!(send(&app, "PATCH", &format!("/api/roles/{muzzle}"), Some(&mgr), Some(json!({ "permissions": READ_MESSAGES }))).await.0, StatusCode::FORBIDDEN, "edited the role");
    assert!(!can_read(&app, &mgr, &open).await, "shed a denial");

    // 3. @everyone's base permissions can't lift a channel's denial (overrides apply after).
    let _ = send(&app, "PATCH", &format!("/api/roles/{everyone}"), Some(&mgr), Some(json!({ "permissions": crate::perms::DEFAULT_PERMISSIONS }))).await;
    assert!(!can_read(&app, &mgr, &private).await, "through @everyone's base permissions");

    // A role of their own WITHOUT overrides is still theirs to edit; roles below them they
    // don't hold still assignable to others (the manager's ordinary job).
    let plain = new_role(&app, &owner, &server, 0, 3).await;
    assign(&app, &owner, &server, &mgr_id, &plain).await;
    assert_eq!(send(&app, "PATCH", &format!("/api/roles/{plain}"), Some(&mgr), Some(json!({ "position": 1 }))).await.0, StatusCode::OK);
    let (other_id, _) = member(&app, &owner, &server, "other").await;
    assert_eq!(send(&app, "PUT", &role_path(&other_id, &side), Some(&mgr), None).await.0, StatusCode::OK);

    // The owner and administrators are unaffected.
    assert_eq!(send(&app, "PUT", &role_path(&admin_id, &side), Some(&admin), None).await.0, StatusCode::OK, "an administrator takes a role");
    assert_eq!(send(&app, "DELETE", &role_path(&admin_id, &side), Some(&admin), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, "DELETE", &role_path(&mgr_id, &muzzle), Some(&owner), None).await.0, StatusCode::OK, "the owner lifts it");
    assert!(can_read(&app, &mgr, &open).await);
}

/// The security review's case (B1): moderator M lets their own second account F into a private
/// channel with a member override. Below administrator that is refused, as is reading who has
/// access; an administrator may do both.
#[tokio::test]
async fn a_moderator_cannot_let_a_second_account_in() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (mod_id, moderator) = member(&app, &owner, &server, "mod").await;
    let (alt_id, alt) = member(&app, &owner, &server, "alt").await;
    let (admin_id, admin) = member(&app, &owner, &server, "admin").await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let mod_role = new_role(&app, &owner, &server, MANAGE_ROLES | MANAGE_CHANNELS | crate::perms::DEFAULT_PERMISSIONS, 5).await;
    assign(&app, &owner, &server, &mod_id, &mod_role).await;
    let admin_role = new_role(&app, &owner, &server, ADMINISTRATOR, 6).await;
    assign(&app, &owner, &server, &admin_id, &admin_role).await;
    let leads = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &leads, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);

    for (allow, deny) in [(READ_MESSAGES, 0), (SEND_MESSAGES, 0), (CONNECT_VOICE, 0), (0, READ_MESSAGES), (0, SEND_MESSAGES)] {
        assert_eq!(put(&app, &moderator, &leads, json!({ "user_id": alt_id }), allow, deny).await, StatusCode::FORBIDDEN, "{allow}/{deny}");
    }
    assert!(!can_read(&app, &alt, &leads).await, "the second account got in");
    assert_eq!(send(&app, "GET", &format!("/api/channels/{leads}/overrides"), Some(&moderator), None).await.0, StatusCode::FORBIDDEN);

    assert_eq!(send(&app, "GET", &format!("/api/channels/{leads}/overrides"), Some(&admin), None).await.0, StatusCode::OK);
    assert_eq!(put(&app, &admin, &leads, json!({ "user_id": alt_id }), READ_MESSAGES, 0).await, StatusCode::OK);
    assert!(can_read(&app, &alt, &leads).await);
    // And nobody, administrators included, allows @everyone to send by an override.
    assert_eq!(put(&app, &admin, &leads, json!({ "role_id": everyone }), SEND_MESSAGES, READ_MESSAGES).await, StatusCode::BAD_REQUEST);
    assert_eq!(put(&app, &owner, &leads, json!({ "role_id": everyone }), SEND_MESSAGES, READ_MESSAGES).await, StatusCode::BAD_REQUEST);
}

async fn readmit(app: &Router, owner: &str, server: &str, token: &str) {
    let (status, res) = send(app, "POST", &format!("/api/servers/{server}/invites"), Some(owner), Some(json!({ "kind": "token" }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let code = res["code"].as_str().unwrap();
    let (status, res) = send(app, "POST", &format!("/api/invites/{code}/accept"), Some(token), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

/// S1: a member's own overrides go with their membership. Kicked (or leaving, or banned) while
/// let into a private channel, saved again without them, admitted again: they can't read it.
#[tokio::test]
async fn overrides_do_not_survive_leaving() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (bob_id, bob) = member(&app, &owner, &server, "bob").await;
    let (carol_id, carol) = member(&app, &owner, &server, "carol").await;
    let (dave_id, dave) = member(&app, &owner, &server, "dave").await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let ch = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    for id in [&bob_id, &carol_id, &dave_id] {
        assert_eq!(put(&app, &owner, &ch, json!({ "user_id": id }), READ_MESSAGES, 0).await, StatusCode::OK);
    }
    let held = |user: String| {
        let db = state.db.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM channel_permission_overrides WHERE user_id = $1").bind(user).fetch_one(&db).await.unwrap()
        }
    };

    // Kick bob, leave as carol, ban dave.
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{bob_id}"), Some(&owner), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{carol_id}"), Some(&carol), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, "POST", &format!("/api/servers/{server}/bans/{dave_id}"), Some(&owner), Some(json!({}))).await.0, StatusCode::OK);
    for id in [&bob_id, &carol_id, &dave_id] {
        assert_eq!(held(id.to_string()).await, 0, "an override outlived its member");
    }

    // The channel is saved again without them; they come back.
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES | crate::perms::ADD_REACTIONS).await, StatusCode::OK);
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/bans/{dave_id}"), Some(&owner), None).await.0, StatusCode::OK);
    for token in [&bob, &carol, &dave] {
        readmit(&app, &owner, &server, token).await;
        assert!(!can_read(&app, token, &ch).await, "back in a private channel through an old override");
    }
}

/// S2: the host itself refuses a voice channel from a member kept out of an existing one (the
/// skwod's calls are not split by a manager shut out of a private room).
#[tokio::test]
async fn no_voice_room_beside_one_you_are_kept_out_of() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (mgr_id, mgr) = member(&app, &owner, &server, "mgr").await;
    let mgr_role = new_role(&app, &owner, &server, MANAGE_CHANNELS | crate::perms::DEFAULT_PERMISSIONS, 1).await;
    assign(&app, &owner, &server, &mgr_id, &mgr_role).await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let room = channel(&app, &owner, &server, "voice").await;
    let create = |kind: &'static str| {
        let (app, path, token) = (app.clone(), format!("/api/servers/{server}/channels"), mgr.clone());
        async move { send(&app, "POST", &path, Some(&token), Some(json!({ "name_ciphertext": b64(b"x"), "type": kind }))).await.0 }
    };
    // Open room: a manager may add another.
    assert_eq!(create("voice").await, StatusCode::OK);
    let rooms = |db: crate::state::Db| async move {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM channels WHERE type = 'voice'").fetch_one(&db).await.unwrap()
    };
    let before = rooms(state.db.clone()).await;
    // Private, and the manager kept out: refused. Text channels are still theirs to make.
    assert_eq!(put(&app, &owner, &room, json!({ "role_id": everyone }), 0, READ_MESSAGES | CONNECT_VOICE).await, StatusCode::OK);
    assert_eq!(create("voice").await, StatusCode::FORBIDDEN);
    assert_eq!(rooms(state.db.clone()).await, before, "a voice room was opened beside the private one");
    assert_eq!(create("text").await, StatusCode::OK);
    // Let in: allowed again.
    assert_eq!(put(&app, &owner, &room, json!({ "user_id": mgr_id }), READ_MESSAGES | CONNECT_VOICE, 0).await, StatusCode::OK);
    assert_eq!(create("voice").await, StatusCode::OK);
}

/// S3: moderating and attaching need Read in the channel too. A moderator kept out of a private
/// channel can't delete others' messages, pin, or clear it; a member kept out can't attach.
#[tokio::test]
async fn moderation_and_attaching_need_reading() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (mod_id, moderator) = member(&app, &owner, &server, "mod").await;
    let (bob_id, bob) = member(&app, &owner, &server, "bob").await;
    let mod_role = new_role(&app, &owner, &server, crate::perms::MANAGE_MESSAGES | crate::perms::DEFAULT_PERMISSIONS, 1).await;
    assign(&app, &owner, &server, &mod_id, &mod_role).await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let ch = channel(&app, &owner, &server, "text").await;
    let post = |token: String| {
        let (app, path) = (app.clone(), format!("/api/channels/{ch}/messages"));
        async move {
            let (status, res) = send(&app, "POST", &path, Some(&token), Some(json!({ "ciphertext": b64(b"x") }))).await;
            assert_eq!(status, StatusCode::OK, "{res}");
            res["message_id"].as_str().unwrap().to_string()
        }
    };
    let owners = post(owner.clone()).await;
    let bobs = post(bob.clone()).await;
    // While the moderator reads: pinning works (the baseline).
    assert_eq!(send(&app, "PUT", &format!("/api/messages/{owners}/pin"), Some(&moderator), None).await.0, StatusCode::OK);

    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    let _ = bob_id;
    assert_eq!(send(&app, "DELETE", &format!("/api/messages/{owners}/pin"), Some(&moderator), None).await.0, StatusCode::FORBIDDEN, "unpinned");
    assert_eq!(send(&app, "PUT", &format!("/api/messages/{owners}/pin"), Some(&moderator), None).await.0, StatusCode::FORBIDDEN, "pinned");
    assert_eq!(send(&app, "DELETE", &format!("/api/messages/{owners}"), Some(&moderator), None).await.0, StatusCode::FORBIDDEN, "deleted another's message");
    assert_eq!(send(&app, "DELETE", &format!("/api/channels/{ch}/messages"), Some(&moderator), None).await.0, StatusCode::FORBIDDEN, "cleared the channel");
    let (status, _) = send(&app, "POST", &format!("/api/messages/{bobs}/attachments"), Some(&bob),
        Some(json!({ "blob_id": "00000000-0000-0000-0000-000000000000", "metadata_ciphertext": b64(b"m") }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "attached in a channel he can't read");
    // The owner (reads everything) still moderates.
    assert_eq!(send(&app, "DELETE", &format!("/api/messages/{owners}/pin"), Some(&owner), None).await.0, StatusCode::OK);
}

/// Review follow-up: the write REPLACES the target's override, so below administrator it can't
/// be used to clear (or rewrite) one that decides access. A sub-admin clearing a member's Read
/// denial gets 403, the row is untouched, and the member still can't read. Nor can they move
/// access through roles: assigning or removing (on anyone), deleting or reordering a role that
/// carries a Read/Send/Connect override. An administrator can do all of it.
#[tokio::test]
async fn a_manager_cannot_clear_or_move_access() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (mgr_id, mgr) = member(&app, &owner, &server, "mgr").await;
    let (bob_id, bob) = member(&app, &owner, &server, "bob").await;
    let (alt_id, alt) = member(&app, &owner, &server, "alt").await;
    let (admin_id, admin) = member(&app, &owner, &server, "admin").await;
    let mgr_role = new_role(&app, &owner, &server, MANAGE_ROLES | crate::perms::DEFAULT_PERMISSIONS, 5).await;
    assign(&app, &owner, &server, &mgr_id, &mgr_role).await;
    let admin_role = new_role(&app, &owner, &server, ADMINISTRATOR, 6).await;
    assign(&app, &owner, &server, &admin_id, &admin_role).await;
    let everyone = everyone_role(&app, &owner, &server).await;

    // Bob is kept out of an open channel by a member override.
    let open = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &open, json!({ "user_id": bob_id }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert!(!can_read(&app, &bob, &open).await);
    for (allow, deny) in [(0, 0), (0, crate::perms::ADD_REACTIONS), (crate::perms::ADD_REACTIONS, 0)] {
        assert_eq!(put(&app, &mgr, &open, json!({ "user_id": bob_id }), allow, deny).await, StatusCode::FORBIDDEN, "rewrote bob's denial as {allow}/{deny}");
    }
    let row: (i64, i64) = sqlx::query_as("SELECT allow, deny FROM channel_permission_overrides WHERE channel_id = $1 AND user_id = $2")
        .bind(&open).bind(&bob_id).fetch_one(&state.db).await.unwrap();
    assert_eq!(row, (0, READ_MESSAGES), "the row changed");
    assert!(!can_read(&app, &bob, &open).await, "bob got back in");

    // Access through roles.
    let private = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &private, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    let readers = new_role(&app, &owner, &server, 0, 1).await;
    assert_eq!(put(&app, &owner, &private, json!({ "role_id": readers }), READ_MESSAGES, 0).await, StatusCode::OK);
    let muzzle = new_role(&app, &owner, &server, 0, 2).await;
    assert_eq!(put(&app, &owner, &open, json!({ "role_id": muzzle }), 0, READ_MESSAGES).await, StatusCode::OK);
    assign(&app, &owner, &server, &bob_id, &muzzle).await;
    let role_path = |user: &str, role: &str| format!("/api/servers/{server}/members/{user}/roles/{role}");
    assert_eq!(send(&app, "PUT", &role_path(&alt_id, &readers), Some(&mgr), None).await.0, StatusCode::FORBIDDEN, "gave a second account a readers role");
    assert!(!can_read(&app, &alt, &private).await);
    assert_eq!(send(&app, "DELETE", &role_path(&bob_id, &muzzle), Some(&mgr), None).await.0, StatusCode::FORBIDDEN, "took a denying role off bob");
    assert_eq!(send(&app, "DELETE", &format!("/api/roles/{muzzle}"), Some(&mgr), None).await.0, StatusCode::FORBIDDEN, "deleted a denying role");
    assert_eq!(send(&app, "PATCH", &format!("/api/roles/{readers}"), Some(&mgr), Some(json!({ "position": 3 }))).await.0, StatusCode::FORBIDDEN, "reordered an access role");
    // A role with no access override is still the manager's to hand out.
    let plain = new_role(&app, &owner, &server, 0, 1).await;
    assert_eq!(send(&app, "PUT", &role_path(&alt_id, &plain), Some(&mgr), None).await.0, StatusCode::OK);

    // An administrator may.
    assert_eq!(put(&app, &admin, &open, json!({ "user_id": bob_id }), 0, 0).await, StatusCode::OK);
    assert_eq!(send(&app, "DELETE", &role_path(&bob_id, &muzzle), Some(&admin), None).await.0, StatusCode::OK);
    assert!(can_read(&app, &bob, &open).await);
    assert_eq!(send(&app, "PUT", &role_path(&alt_id, &readers), Some(&admin), None).await.0, StatusCode::OK);
    assert!(can_read(&app, &alt, &private).await);
}

/// A member kept out by their own override stays kept out across kick and rejoin: leaving drops
/// what their overrides grant, never what they deny.
#[tokio::test]
async fn a_denial_survives_kick_and_rejoin() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (dave_id, dave) = member(&app, &owner, &server, "dave").await;
    let open = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &open, json!({ "user_id": dave_id }), crate::perms::ADD_REACTIONS, READ_MESSAGES).await, StatusCode::OK);
    assert!(!can_read(&app, &dave, &open).await);
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{dave_id}"), Some(&owner), None).await.0, StatusCode::OK);
    readmit(&app, &owner, &server, &dave).await;
    assert!(!can_read(&app, &dave, &open).await, "a kick and a re-invite lifted the denial");
    let row: (i64, i64) = sqlx::query_as("SELECT allow, deny FROM channel_permission_overrides WHERE channel_id = $1 AND user_id = $2")
        .bind(&open).bind(&dave_id).fetch_one(&state.db).await.unwrap();
    assert_eq!(row, (0, READ_MESSAGES), "the grant goes, the denial stays");
}

/// Review follow-up: a member kept out of a channel by a ROLE ("no #leads") is kicked by a
/// moderator below administrator, invited back (without the role), and still can't read it —
/// the role's denial became theirs on the way out. Moderators may still kick.
#[tokio::test]
async fn a_role_denial_survives_kick_and_rejoin() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (mod_id, moderator) = member(&app, &owner, &server, "mod").await;
    let (erin_id, erin) = member(&app, &owner, &server, "erin").await;
    let mod_role = new_role(&app, &owner, &server, crate::perms::KICK_MEMBERS | crate::perms::DEFAULT_PERMISSIONS, 5).await;
    assign(&app, &owner, &server, &mod_id, &mod_role).await;
    let leads = channel(&app, &owner, &server, "text").await;
    let no_leads = new_role(&app, &owner, &server, 0, 1).await;
    assert_eq!(put(&app, &owner, &leads, json!({ "role_id": no_leads }), 0, READ_MESSAGES | SEND_MESSAGES).await, StatusCode::OK);
    assign(&app, &owner, &server, &erin_id, &no_leads).await;
    assert!(!can_read(&app, &erin, &leads).await);

    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{erin_id}"), Some(&moderator), None).await.0, StatusCode::OK, "a moderator may kick");
    readmit(&app, &owner, &server, &erin).await;
    assert!(!can_read(&app, &erin, &leads).await, "kicking shed a role's denial");
    let row: (i64, i64) = sqlx::query_as("SELECT allow, deny FROM channel_permission_overrides WHERE channel_id = $1 AND user_id = $2")
        .bind(&leads).bind(&erin_id).fetch_one(&state.db).await.unwrap();
    assert_eq!(row, (0, READ_MESSAGES | SEND_MESSAGES));

    // Leaving and banning carry it the same way.
    let (fay_id, fay) = member(&app, &owner, &server, "fay").await;
    let (gus_id, gus) = member(&app, &owner, &server, "gus").await;
    assign(&app, &owner, &server, &fay_id, &no_leads).await;
    assign(&app, &owner, &server, &gus_id, &no_leads).await;
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{fay_id}"), Some(&fay), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, "POST", &format!("/api/servers/{server}/bans/{gus_id}"), Some(&owner), Some(json!({}))).await.0, StatusCode::OK);
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/bans/{gus_id}"), Some(&owner), None).await.0, StatusCode::OK);
    for token in [&fay, &gus] {
        readmit(&app, &owner, &server, token).await;
        assert!(!can_read(&app, token, &leads).await, "leaving or a ban shed a role's denial");
    }
}

/// Review follow-up: only what a member's roles ACTUALLY denied is carried. Holding a role that
/// denies Read and a higher one that allows it back, they read; after a kick and a re-invite
/// (without either role) they still read — no stricter than what applied.
#[tokio::test]
async fn a_denial_a_higher_role_lifted_is_not_carried() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (erin_id, erin) = member(&app, &owner, &server, "erin").await;
    let leads = channel(&app, &owner, &server, "text").await;
    let no_leads = new_role(&app, &owner, &server, 0, 1).await;
    let leads_ok = new_role(&app, &owner, &server, 0, 2).await;
    assert_eq!(put(&app, &owner, &leads, json!({ "role_id": no_leads }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &leads, json!({ "role_id": leads_ok }), READ_MESSAGES, 0).await, StatusCode::OK);
    assign(&app, &owner, &server, &erin_id, &no_leads).await;
    assign(&app, &owner, &server, &erin_id, &leads_ok).await;
    assert!(can_read(&app, &erin, &leads).await);
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{erin_id}"), Some(&owner), None).await.0, StatusCode::OK);
    readmit(&app, &owner, &server, &erin).await;
    assert!(can_read(&app, &erin, &leads).await, "carried a denial that was not in effect");
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_permission_overrides WHERE user_id = $1").bind(&erin_id).fetch_one(&state.db).await.unwrap();
    assert_eq!(rows, 0);
}

/// Review follow-up: carrying a denial respects the per-channel override limit. At the limit
/// the removal is refused (the member stays, the denial is never lost) until a slot is freed.
#[tokio::test]
async fn carrying_a_denial_respects_the_limit() {
    use crate::structure::MAX_CHANNEL_OVERRIDES;
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (erin_id, erin) = member(&app, &owner, &server, "erin").await;
    let leads = channel(&app, &owner, &server, "text").await;
    let no_leads = new_role(&app, &owner, &server, 0, 1).await;
    assert_eq!(put(&app, &owner, &leads, json!({ "role_id": no_leads }), 0, READ_MESSAGES).await, StatusCode::OK);
    assign(&app, &owner, &server, &erin_id, &no_leads).await;
    let filler = new_role(&app, &owner, &server, 0, 2).await;
    for _ in 0..MAX_CHANNEL_OVERRIDES - 1 {
        sqlx::query("INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ($1, $2, $3, NULL, 0, 512, 0, 0)")
            .bind(crate::state::new_id()).bind(&leads).bind(&filler).execute(&state.db).await.unwrap();
    }
    let kick = || {
        let (app, path, token) = (app.clone(), format!("/api/servers/{server}/members/{erin_id}"), owner.clone());
        async move { send(&app, "DELETE", &path, Some(&token), None).await.0 }
    };
    assert_eq!(kick().await, StatusCode::BAD_REQUEST, "at the limit");
    let count = || {
        let (db, ch) = (state.db.clone(), leads.clone());
        async move { sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1").bind(ch).fetch_one(&db).await.unwrap() }
    };
    assert_eq!(count().await, MAX_CHANNEL_OVERRIDES, "the limit was passed");
    assert!(!can_read(&app, &erin, &leads).await);
    let still: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM server_members WHERE server_id = $1 AND user_id = $2").bind(&server).bind(&erin_id).fetch_one(&state.db).await.unwrap();
    assert_eq!(still, 1, "a refused removal removed her anyway");
    // A slot is freed: the removal goes through, the denial is carried, nothing passes the limit.
    let one: String = sqlx::query_scalar("SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND role_id = $2 LIMIT 1").bind(&leads).bind(&filler).fetch_one(&state.db).await.unwrap();
    sqlx::query("DELETE FROM channel_permission_overrides WHERE id = $1").bind(one).execute(&state.db).await.unwrap();
    assert_eq!(kick().await, StatusCode::OK);
    assert_eq!(count().await, MAX_CHANNEL_OVERRIDES);
    readmit(&app, &owner, &server, &erin).await;
    assert!(!can_read(&app, &erin, &leads).await);
}
