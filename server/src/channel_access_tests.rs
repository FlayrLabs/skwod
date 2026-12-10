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

    // 0.56.3 review (F1): a role of their own is not theirs to edit even without overrides (a
    // write to a role acts on everyone who holds it, themselves included); roles below them they
    // don't hold are still theirs to edit and to assign to others (the manager's ordinary job).
    let plain = new_role(&app, &owner, &server, 0, 3).await;
    assign(&app, &owner, &server, &mgr_id, &plain).await;
    assert_eq!(send(&app, "PATCH", &format!("/api/roles/{plain}"), Some(&mgr), Some(json!({ "position": 1 }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "PATCH", &format!("/api/roles/{side}"), Some(&mgr), Some(json!({ "position": 2 }))).await.0, StatusCode::OK);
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

/// The per-channel override limit never refuses a leave, a kick or a ban, also when what is kept
/// is an ACCESS denial; nothing is lost, nothing passes the limit, and nobody who left uses it up.
#[tokio::test]
async fn the_override_limit_never_refuses_a_removal() {
    use crate::structure::MAX_CHANNEL_OVERRIDES;
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let leads = channel(&app, &owner, &server, "text").await;
    let no_leads = new_role(&app, &owner, &server, 0, 1).await;
    assert_eq!(put(&app, &owner, &leads, json!({ "role_id": no_leads }), 0, READ_MESSAGES | SEND_MESSAGES).await, StatusCode::OK);
    fill_with_role_overrides(&state, &app, &owner, &server, &leads, MAX_CHANNEL_OVERRIDES - 1).await;
    for how in ["leave", "kick", "ban"] {
        let (id, token) = member(&app, &owner, &server, &format!("{how}er")).await;
        assign(&app, &owner, &server, &id, &no_leads).await;
        assert!(!can_read(&app, &token, &leads).await);
        let path = format!("/api/servers/{server}/members/{id}");
        let (status, res) = match how {
            "leave" => send(&app, "DELETE", &path, Some(&token), None).await,
            "kick" => send(&app, "DELETE", &path, Some(&owner), None).await,
            _ => send(&app, "POST", &format!("/api/servers/{server}/bans/{id}"), Some(&owner), Some(json!({}))).await,
        };
        assert_eq!(status, StatusCode::OK, "{how} at the limit: {res}");
        if how == "ban" {
            assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/bans/{id}"), Some(&owner), None).await.0, StatusCode::OK);
        }
        readmit(&app, &owner, &server, &token).await;
        assert!(!can_read(&app, &token, &leads).await, "{how} shed the denial");
        let eff = crate::structure::effective_permissions(&state, &server, &id, Some(&leads)).await.unwrap();
        assert_eq!(eff & (READ_MESSAGES | SEND_MESSAGES), 0);
        // The load of every channel at once says the same.
        assert_eq!(crate::structure::channel_permissions(&state, &server, &id).await.unwrap().in_channel(&leads), eff);
    }
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1").bind(&leads).fetch_one(&state.db).await.unwrap();
    assert_eq!(rows, MAX_CHANNEL_OVERRIDES, "the limit was passed");
}

/// `n` overrides on one role, straight into the database (the routes keep one per role).
async fn fill_with_role_overrides(state: &crate::state::AppState, app: &Router, owner: &str, server: &str, channel: &str, n: i64) {
    let filler = new_role(app, owner, server, 0, 2).await;
    for _ in 0..n {
        sqlx::query("INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ($1, $2, $3, NULL, 0, 512, 0, 0)")
            .bind(crate::state::new_id()).bind(channel).bind(&filler).execute(&state.db).await.unwrap();
    }
}

/// Members who left take none of a channel's limit, their own overrides included.
#[tokio::test]
async fn those_who_left_use_up_no_overrides() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let ch = channel(&app, &owner, &server, "text").await;
    let (dave_id, dave) = member(&app, &owner, &server, "dave").await;
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": dave_id }), crate::perms::ADD_REACTIONS, READ_MESSAGES).await, StatusCode::OK);
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{dave_id}"), Some(&dave), None).await.0, StatusCode::OK);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1").bind(&ch).fetch_one(&state.db).await.unwrap();
    assert_eq!(rows, 0, "an override of someone who left still counts");
    readmit(&app, &owner, &server, &dave).await;
    assert!(!can_read(&app, &dave, &ch).await);
}

/// A channel whose override list is full can still be made private, by an administrator, and its
/// list still loads (clients refuse one past the limit).
#[tokio::test]
async fn a_full_channel_can_be_made_private() {
    use crate::structure::{MAX_CHANNEL_OVERRIDES, MAX_MEMBER_OVERRIDES};
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let everyone = everyone_role(&app, &owner, &server).await;
    let (admin_id, admin) = member(&app, &owner, &server, "admin").await;
    let boss = new_role(&app, &owner, &server, ADMINISTRATOR, 5).await;
    assign(&app, &owner, &server, &admin_id, &boss).await;
    let (bob_id, bob) = member(&app, &owner, &server, "bob").await;
    let (carol_id, carol) = member(&app, &owner, &server, "carol").await;
    let full = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &full, json!({ "user_id": bob_id }), 0, crate::perms::ADD_REACTIONS).await, StatusCode::OK);
    fill_with_role_overrides(&state, &app, &owner, &server, &full, MAX_CHANNEL_OVERRIDES - 1).await;
    assert!(can_read(&app, &carol, &full).await);
    assert_eq!(put(&app, &admin, &full, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK, "could not be made private");
    assert!(!can_read(&app, &carol, &full).await && !can_read(&app, &bob, &full).await);
    let (status, res) = send(&app, "GET", &format!("/api/channels/{full}/overrides"), Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    let list = res["overrides"].as_array().unwrap();
    assert_eq!(list.len() as i64, MAX_CHANNEL_OVERRIDES, "clients refuse a longer list");
    assert_eq!(list[0]["role_id"], everyone.as_str());
    assert_eq!(res["incomplete"], true, "only bob's entry, which grants nothing, is left out");
    assert!(list.iter().all(|o| o["user_id"].is_null()));

    // Members' overrides leave room for every role's: at their limit a role may still be let in.
    let ch = channel(&app, &owner, &server, "text").await;
    for _ in 0..MAX_MEMBER_OVERRIDES {
        sqlx::query("INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ($1, $2, NULL, $3, 0, 512, 0, 0)")
            .bind(crate::state::new_id()).bind(&ch).bind(&bob_id).execute(&state.db).await.unwrap();
    }
    assert_eq!(put(&app, &admin, &ch, json!({ "user_id": carol_id }), 0, READ_MESSAGES).await, StatusCode::BAD_REQUEST);
    let readers = new_role(&app, &owner, &server, 0, 1).await;
    assert_eq!(put(&app, &admin, &ch, json!({ "role_id": readers }), READ_MESSAGES, 0).await, StatusCode::OK);
    assert_eq!(put(&app, &admin, &ch, json!({ "role_id": everyone }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert!(!can_read(&app, &carol, &ch).await);
}

/// A list past the limit (installed apps know no `incomplete`) leaves out only minor denials of
/// members; one of Read, Send or Connect never. When those alone pass it, all of it is sent, which
/// the apps refuse as a whole. Whatever the list says, who gets the channel's keys is judged by
/// the enforced permissions: someone denied Read is not among them.
#[tokio::test]
async fn a_long_list_never_hides_an_access_denial() {
    use crate::accounts_tests::first_device;
    use crate::structure::MAX_CHANNEL_OVERRIDES;
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let ch = channel(&app, &owner, &server, "text").await;
    let mut ids = Vec::new();
    for name in ["bob", "carol", "dan", "erin"] {
        let (id, token) = member(&app, &owner, &server, name).await;
        first_device(&app, &token).await;
        ids.push(id);
    }
    let [bob, carol, dan, erin] = ids.try_into().unwrap();
    // carol's override is the last by id; dan's denial is carried, so listed after every override.
    for (id, user, deny) in [("zz1", &bob, 512), ("zz2", &carol, READ_MESSAGES)] {
        sqlx::query("INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ($1, $2, NULL, $3, 0, $4, 0, 0)")
            .bind(id).bind(&ch).bind(user).bind(deny).execute(&state.db).await.unwrap();
    }
    sqlx::query("INSERT INTO carried_denials (server_id, user_id, channel_id, deny, created_at) VALUES ($1, $2, $3, $4, 0)")
        .bind(&server).bind(&dan).bind(&ch).bind(READ_MESSAGES).execute(&state.db).await.unwrap();
    let list = || async {
        let (status, res) = send(&app, "GET", &format!("/api/channels/{ch}/overrides"), Some(&owner), None).await;
        assert_eq!(status, StatusCode::OK);
        let rows = res["overrides"].as_array().unwrap().clone();
        let has = |u: &String| rows.iter().any(|o| o["user_id"] == u.as_str());
        (rows.len() as i64, has(&bob), has(&carol), has(&dan), res["incomplete"].as_bool().unwrap())
    };
    fill_with_role_overrides(&state, &app, &owner, &server, &ch, MAX_CHANNEL_OVERRIDES - 2).await;
    assert_eq!(list().await, (MAX_CHANNEL_OVERRIDES, false, true, true, true), "only bob's minor denial is left out");
    fill_with_role_overrides(&state, &app, &owner, &server, &ch, 1).await;
    assert_eq!(list().await, (MAX_CHANNEL_OVERRIDES + 2, true, true, true, false), "nothing is hidden, and clients refuse the whole of it");

    let (status, res) = send(&app, "GET", &format!("/api/e2ee/member-devices?server_id={server}&channel_id={ch}&need=read"), Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let keyed = |u: &String| res["devices"].as_array().unwrap().iter().any(|d| d["user_id"] == u.as_str());
    assert!(keyed(&bob) && keyed(&erin), "{res}");
    assert!(!keyed(&carol) && !keyed(&dan), "someone denied Read would be sent the channel's keys");
}

/// An override that is there already can be changed, also where there are more on members than
/// may be added now (an older host had no such limit).
#[tokio::test]
async fn an_existing_member_override_can_be_replaced_past_the_members_limit() {
    use crate::structure::MAX_MEMBER_OVERRIDES;
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let (bob_id, _) = member(&app, &owner, &server, "bob").await;
    let (carol_id, carol) = member(&app, &owner, &server, "carol").await;
    let ch = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": carol_id }), 0, SEND_MESSAGES).await, StatusCode::OK);
    for _ in 0..MAX_MEMBER_OVERRIDES + 10 {
        sqlx::query("INSERT INTO channel_permission_overrides (id, channel_id, role_id, user_id, allow, deny, created_at, updated_at) VALUES ($1, $2, NULL, $3, 0, 512, 0, 0)")
            .bind(crate::state::new_id()).bind(&ch).bind(&bob_id).execute(&state.db).await.unwrap();
    }
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": carol_id }), 0, READ_MESSAGES).await, StatusCode::OK);
    assert!(!can_read(&app, &carol, &ch).await);
}

/// A denial the roles made outlives them for EVERY bit, also one @everyone does not grant: put
/// back on the role that grants it (by a manager below administrator), it is still denied.
/// An administrator's denials too, for when they are one no longer.
#[tokio::test]
async fn a_denial_of_a_bit_only_a_role_grants_survives_rejoin() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let everyone = everyone_role(&app, &owner, &server).await;
    assert_eq!(send(&app, "PATCH", &format!("/api/roles/{everyone}"), Some(&owner), Some(json!({ "permissions": READ_MESSAGES }))).await.0, StatusCode::OK);
    let speaker = new_role(&app, &owner, &server, SEND_MESSAGES, 1).await;
    let muted = new_role(&app, &owner, &server, 0, 2).await;
    let manager = new_role(&app, &owner, &server, MANAGE_ROLES | SEND_MESSAGES, 5).await;
    let general = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &general, json!({ "role_id": muted }), 0, SEND_MESSAGES).await, StatusCode::OK);
    let (mgr_id, mgr) = member(&app, &owner, &server, "mgr").await;
    assign(&app, &owner, &server, &mgr_id, &manager).await;
    let (b_id, b) = member(&app, &owner, &server, "bee").await;
    assign(&app, &owner, &server, &b_id, &speaker).await;
    assign(&app, &owner, &server, &b_id, &muted).await;
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{b_id}"), Some(&b), None).await.0, StatusCode::OK);
    readmit(&app, &owner, &server, &b).await;
    assign(&app, &mgr, &server, &b_id, &speaker).await;
    let eff = |id: String| {
        let (state, server, ch) = (state.clone(), server.clone(), general.clone());
        async move { crate::structure::effective_permissions(&state, &server, &id, Some(&ch)).await.unwrap() }
    };
    assert_eq!(eff(b_id.clone()).await & SEND_MESSAGES, 0, "left and rejoined out of the mute");
    assert_eq!(put(&app, &mgr, &general, json!({ "user_id": b_id }), 0, 0).await, StatusCode::FORBIDDEN, "the manager cannot lift it");

    let (a_id, a) = member(&app, &owner, &server, "ada").await;
    let boss = new_role(&app, &owner, &server, ADMINISTRATOR, 8).await;
    for r in [&boss, &muted] {
        assign(&app, &owner, &server, &a_id, r).await;
    }
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{a_id}"), Some(&a), None).await.0, StatusCode::OK);
    readmit(&app, &owner, &server, &a).await;
    assign(&app, &owner, &server, &a_id, &speaker).await;
    assert_eq!(eff(a_id).await & SEND_MESSAGES, 0);
}

/// A denial that is carried for a member who is back (the channel is full) is listed, and lifted
/// by an override set on them, by whoever could lift it as an override; nobody else.
#[tokio::test]
async fn a_carried_denial_is_seen_and_lifted_by_whoever_could_lift_an_override() {
    use crate::perms::{ADD_REACTIONS, ATTACH_FILES, DEFAULT_PERMISSIONS};
    use crate::structure::MAX_CHANNEL_OVERRIDES;
    let state = test_state().await;
    let (app, _owner_id, owner, server, _) = hosted(&state).await;
    let mods = new_role(&app, &owner, &server, MANAGE_ROLES | DEFAULT_PERMISSIONS, 5).await;
    let (mod_id, moderator) = member(&app, &owner, &server, "mod").await;
    assign(&app, &owner, &server, &mod_id, &mods).await;
    let quiet = new_role(&app, &owner, &server, 0, 1).await;
    let ch = channel(&app, &owner, &server, "text").await;
    let (a_id, a) = member(&app, &owner, &server, "ann").await;
    let (b_id, b) = member(&app, &owner, &server, "ben").await;
    let (c_id, c) = member(&app, &owner, &server, "cat").await;
    let no_access = new_role(&app, &owner, &server, 0, 1).await;
    let no_react = new_role(&app, &owner, &server, 0, 1).await;
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": no_access }), 0, READ_MESSAGES | SEND_MESSAGES).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": quiet }), 0, ATTACH_FILES).await, StatusCode::OK);
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": no_react }), 0, ADD_REACTIONS).await, StatusCode::OK);
    // The moderator lacks Attach Files here themselves.
    assert_eq!(put(&app, &owner, &ch, json!({ "role_id": mods }), 0, ATTACH_FILES).await, StatusCode::OK);
    fill_with_role_overrides(&state, &app, &owner, &server, &ch, MAX_CHANNEL_OVERRIDES - 4).await;
    for (id, token, r) in [(&a_id, &a, &no_access), (&b_id, &b, &quiet), (&c_id, &c, &no_react)] {
        assign(&app, &owner, &server, id, r).await;
        assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{id}"), Some(token), None).await.0, StatusCode::OK);
        readmit(&app, &owner, &server, token).await;
    }
    let eff = |id: &str| {
        let (state, server, ch, id) = (state.clone(), server.clone(), ch.clone(), id.to_string());
        async move { crate::structure::effective_permissions(&state, &server, &id, Some(&ch)).await.unwrap() }
    };
    let carried = |id: &str| {
        let (db, id) = (state.db.clone(), id.to_string());
        async move { sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM carried_denials WHERE user_id = $1").bind(id).fetch_one(&db).await.unwrap() }
    };
    assert_eq!((carried(&a_id).await, carried(&b_id).await, carried(&c_id).await), (1, 1, 1));

    // The moderator sheds neither an access denial nor a bit they lack here; one they hold, yes.
    for id in [&a_id, &b_id] {
        assert_eq!(put(&app, &moderator, &ch, json!({ "user_id": id }), 0, 0).await, StatusCode::FORBIDDEN);
        assert_eq!(put(&app, &moderator, &ch, json!({ "user_id": id }), 0, ADD_REACTIONS).await, StatusCode::FORBIDDEN);
    }
    assert_eq!((eff(&a_id).await & READ_MESSAGES, eff(&b_id).await & ATTACH_FILES), (0, 0));
    assert_eq!(put(&app, &moderator, &ch, json!({ "user_id": c_id }), 0, 0).await, StatusCode::OK);
    assert_ne!(eff(&c_id).await & ADD_REACTIONS, 0);

    // The owner sees it, cannot put a grant where there is no room (and loses nothing trying),
    // can trim it, and can lift it outright.
    sqlx::query("DELETE FROM channel_permission_overrides WHERE id IN (SELECT id FROM channel_permission_overrides WHERE role_id NOT IN ($1, $2, $3, $4) LIMIT 2)")
        .bind(&no_access).bind(&quiet).bind(&no_react).bind(&mods).execute(&state.db).await.unwrap();
    let (_, res) = send(&app, "GET", &format!("/api/channels/{ch}/overrides"), Some(&owner), None).await;
    let seen = res["overrides"].as_array().unwrap().iter().find(|o| o["user_id"] == a_id.as_str()).cloned().expect("the carried denial is not listed");
    assert_eq!((seen["allow"].as_i64(), seen["deny"].as_i64(), res["incomplete"].as_bool()), (Some(0), Some(READ_MESSAGES | SEND_MESSAGES), Some(false)));
    fill_with_role_overrides(&state, &app, &owner, &server, &ch, 2).await;
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": a_id }), READ_MESSAGES, 0).await, StatusCode::BAD_REQUEST);
    assert_eq!(eff(&a_id).await & READ_MESSAGES, 0, "a refused write lifted it");
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": a_id }), 0, SEND_MESSAGES).await, StatusCode::OK, "trimming it needs no room");
    assert_eq!(eff(&a_id).await & (READ_MESSAGES | SEND_MESSAGES), READ_MESSAGES);
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": a_id }), 0, 0).await, StatusCode::OK);
    assert_eq!((eff(&a_id).await & SEND_MESSAGES, carried(&a_id).await), (SEND_MESSAGES, 0));

    // With room, an explicit allow replaces it.
    sqlx::query("DELETE FROM channel_permission_overrides WHERE id IN (SELECT id FROM channel_permission_overrides WHERE role_id NOT IN ($1, $2, $3, $4) LIMIT 2)")
        .bind(&no_access).bind(&quiet).bind(&no_react).bind(&mods).execute(&state.db).await.unwrap();
    assert_eq!(put(&app, &owner, &ch, json!({ "user_id": b_id }), ATTACH_FILES, 0).await, StatusCode::OK);
    assert_eq!((eff(&b_id).await & ATTACH_FILES, carried(&b_id).await), (ATTACH_FILES, 0), "the owner's explicit allow lost to a carried denial");
}

/// However many channels a member is kept out of, none of their denials is dropped.
#[tokio::test]
async fn no_denial_is_dropped_past_any_count() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, first) = hosted(&state).await;
    let (id, token) = member(&app, &owner, &server, "dan").await;
    let muted = new_role(&app, &owner, &server, 0, 1).await;
    assign(&app, &owner, &server, &id, &muted).await;
    const CHANNELS: i64 = 520;
    for i in 0..CHANNELS {
        let ch = format!("bulk-{i}");
        sqlx::query("INSERT INTO channels (id, server_id, name_ciphertext, created_at, updated_at) SELECT $1, server_id, name_ciphertext, 0, 0 FROM channels WHERE id = $2").bind(&ch).bind(&first).execute(&state.db).await.unwrap();
        // Already carried (an earlier time they left), and denied by the role now.
        sqlx::query("INSERT INTO carried_denials (server_id, user_id, channel_id, deny, created_at) VALUES ($1, $2, $3, 512, 0)").bind(&server).bind(&id).bind(&ch).execute(&state.db).await.unwrap();
    }
    let full = channel(&app, &owner, &server, "text").await;
    assert_eq!(put(&app, &owner, &full, json!({ "role_id": muted }), 0, crate::perms::ATTACH_FILES).await, StatusCode::OK);
    fill_with_role_overrides(&state, &app, &owner, &server, &full, crate::structure::MAX_CHANNEL_OVERRIDES - 1).await;
    assert_eq!(send(&app, "DELETE", &format!("/api/servers/{server}/members/{id}"), Some(&token), None).await.0, StatusCode::OK);
    readmit(&app, &owner, &server, &token).await;
    let eff = crate::structure::effective_permissions(&state, &server, &id, Some(&full)).await.unwrap();
    assert_eq!(eff & crate::perms::ATTACH_FILES, 0, "one denial too many was dropped");
}

// ---- override writes racing a leave (0.56.3): a request is held still at a point with
// `structure::pause`, so what happens meanwhile is chosen, not timed ----

/// A request on its own task.
fn request(app: &Router, method: &'static str, path: String, token: &str, body: Option<Value>) -> tokio::task::JoinHandle<StatusCode> {
    let (app, token) = (app.clone(), token.to_string());
    tokio::spawn(async move { send(&app, method, &path, Some(&token), body).await.0 })
}

/// Wait for a request to be held at `pause`.
async fn held(pause: &crate::structure::pause::Pause) {
    tokio::time::timeout(std::time::Duration::from_secs(20), pause.reached.notified()).await.expect("the request never got to the point");
}

/// A skwod with a manager (Manage Roles, below administrator) and a channel where the role
/// `muted` is denied Send.
struct Race {
    state: crate::state::AppState,
    app: Router,
    owner: String,
    server: String,
    ch: String,
    muted: String,
    mgr: String,
    mgr_id: String,
    mgr_role: String,
}

impl Race {
    async fn new() -> Self {
        let state = crate::tests::test_state_concurrent().await;
        let (app, _owner_id, owner, server, _) = hosted(&state).await;
        let ch = channel(&app, &owner, &server, "text").await;
        let muted = new_role(&app, &owner, &server, 0, 1).await;
        assert_eq!(put(&app, &owner, &ch, json!({ "role_id": muted }), 0, SEND_MESSAGES).await, StatusCode::OK);
        let mgr_role = new_role(&app, &owner, &server, MANAGE_ROLES | crate::perms::DEFAULT_PERMISSIONS, 5).await;
        let (mgr_id, mgr) = member(&app, &owner, &server, "mgr").await;
        assign(&app, &owner, &server, &mgr_id, &mgr_role).await;
        Self { state, app, owner, server, ch, muted, mgr, mgr_id, mgr_role }
    }

    async fn muted_member(&self, name: &str) -> (String, String) {
        let (id, token) = member(&self.app, &self.owner, &self.server, name).await;
        assign(&self.app, &self.owner, &self.server, &id, &self.muted).await;
        assert!(!self.may_send(&id).await);
        (id, token)
    }

    async fn may_send(&self, id: &str) -> bool {
        let one = crate::structure::effective_permissions(&self.state, &self.server, id, Some(&self.ch)).await.unwrap();
        assert_eq!(crate::structure::channel_permissions(&self.state, &self.server, id).await.unwrap().in_channel(&self.ch), one);
        one & SEND_MESSAGES != 0
    }

    /// The manager's "clear the override on `target`".
    fn clear(&self, target: Value) -> tokio::task::JoinHandle<StatusCode> {
        let mut body = target;
        body["allow"] = json!(0);
        body["deny"] = json!(0);
        request(&self.app, "PUT", format!("/api/channels/{}/overrides", self.ch), &self.mgr, Some(body))
    }

    /// `id` goes, one way or another.
    fn remove(&self, how: &str, id: &str, token: &str) -> tokio::task::JoinHandle<StatusCode> {
        let path = format!("/api/servers/{}/members/{id}", self.server);
        match how {
            "leave" => request(&self.app, "DELETE", path, token, None),
            "kick" => request(&self.app, "DELETE", path, &self.owner, None),
            _ => request(&self.app, "POST", format!("/api/servers/{}/bans/{id}", self.server), &self.owner, Some(json!({}))),
        }
    }

    async fn back(&self, how: &str, id: &str, token: &str) {
        if how == "ban" {
            assert_eq!(send(&self.app, "DELETE", &format!("/api/servers/{}/bans/{id}", self.server), Some(&self.owner), None).await.0, StatusCode::OK);
        }
        readmit(&self.app, &self.owner, &self.server, token).await;
    }
}

const WAITING: &str = "put_override: before the transaction";
const WRITING: &str = "put_override: inside the transaction";

/// A manager's override write that was on its way while a member left does not shed the denial
/// the leave kept: the member is still gone when it lands…
#[tokio::test]
async fn an_override_write_overtaken_by_a_leave_sheds_nothing() {
    let r = Race::new().await;
    for how in ["leave", "kick", "ban"] {
        let (id, token) = r.muted_member(how).await;
        let pause = crate::structure::pause::next(WAITING, &r.ch);
        let write = r.clear(json!({ "user_id": id }));
        held(&pause).await;
        assert_eq!(r.remove(how, &id, &token).await.unwrap(), StatusCode::OK);
        pause.go.notify_one();
        let status = write.await.unwrap();
        r.back(how, &id, &token).await;
        assert!(!r.may_send(&id).await, "{how}: rejoined unmuted");
        assert_eq!(status, StatusCode::NOT_FOUND, "{how}");
    }
}

/// …or already back.
#[tokio::test]
async fn an_override_write_overtaken_by_a_leave_and_rejoin_sheds_nothing() {
    let r = Race::new().await;
    for how in ["leave", "kick", "ban"] {
        let (id, token) = r.muted_member(how).await;
        let pause = crate::structure::pause::next(WAITING, &r.ch);
        let write = r.clear(json!({ "user_id": id }));
        held(&pause).await;
        assert_eq!(r.remove(how, &id, &token).await.unwrap(), StatusCode::OK);
        r.back(how, &id, &token).await;
        pause.go.notify_one();
        let status = write.await.unwrap();
        assert!(!r.may_send(&id).await, "{how}: unmuted");
        assert_eq!(status, StatusCode::FORBIDDEN, "{how}");
    }
}

/// The other way around: the write is inside its transaction, and a removal that starts then
/// waits for it (neither fails: no deadlock), and keeps the denial.
#[tokio::test]
async fn a_removal_waits_for_an_override_write_under_way() {
    let r = Race::new().await;
    for how in ["leave", "kick", "ban"] {
        let (id, token) = r.muted_member(how).await;
        let pause = crate::structure::pause::next(WRITING, &r.ch);
        let write = r.clear(json!({ "user_id": id }));
        held(&pause).await;
        let mut removal = r.remove(how, &id, &token);
        let early = tokio::time::timeout(std::time::Duration::from_millis(700), &mut removal).await;
        pause.go.notify_one();
        assert_eq!(write.await.unwrap(), StatusCode::OK);
        let waited = early.is_err();
        let status = match early {
            Ok(done) => done.unwrap(),
            Err(_) => removal.await.unwrap(),
        };
        assert_eq!(status, StatusCode::OK);
        r.back(how, &id, &token).await;
        assert!(!r.may_send(&id).await, "{how}: rejoined unmuted");
        assert!(waited, "{how}: did not wait");
    }
}

/// A write judged before the target's override (or the writer's own rank) changed is judged
/// again: a denial set meanwhile on the member or role, which the manager may not lift, stays.
/// Deleting the role, which deletes its overrides, the same.
#[tokio::test]
async fn an_override_write_is_judged_by_what_it_replaces() {
    let r = Race::new().await;
    let denied = |column: &'static str, id: String| {
        let (db, ch) = (r.state.db.clone(), r.ch.clone());
        async move {
            let deny: Option<i64> = sqlx::query_scalar(&format!("SELECT deny FROM channel_permission_overrides WHERE channel_id = $1 AND {column} = $2")).bind(ch).bind(id).fetch_optional(&db).await.unwrap();
            deny.unwrap_or(0) & SEND_MESSAGES != 0
        }
    };
    // On a member.
    let (bob, _) = member(&r.app, &r.owner, &r.server, "bob").await;
    let pause = crate::structure::pause::next(WAITING, &r.ch);
    let write = r.clear(json!({ "user_id": bob }));
    held(&pause).await;
    assert_eq!(put(&r.app, &r.owner, &r.ch, json!({ "user_id": bob }), 0, SEND_MESSAGES).await, StatusCode::OK);
    pause.go.notify_one();
    assert_eq!(write.await.unwrap(), StatusCode::FORBIDDEN);
    assert!(denied("user_id", bob).await);

    // On a role.
    let plain = new_role(&r.app, &r.owner, &r.server, 0, 1).await;
    let pause = crate::structure::pause::next(WAITING, &r.ch);
    let write = r.clear(json!({ "role_id": plain }));
    held(&pause).await;
    assert_eq!(put(&r.app, &r.owner, &r.ch, json!({ "role_id": plain }), 0, SEND_MESSAGES).await, StatusCode::OK);
    pause.go.notify_one();
    assert_eq!(write.await.unwrap(), StatusCode::FORBIDDEN);
    assert!(denied("role_id", plain).await);

    // A role deleted.
    let doomed = new_role(&r.app, &r.owner, &r.server, 0, 1).await;
    let pause = crate::structure::pause::next("delete_role: before the transaction", &doomed);
    let delete = request(&r.app, "DELETE", format!("/api/roles/{doomed}"), &r.mgr, None);
    held(&pause).await;
    assert_eq!(put(&r.app, &r.owner, &r.ch, json!({ "role_id": doomed }), 0, SEND_MESSAGES).await, StatusCode::OK);
    pause.go.notify_one();
    assert_eq!(delete.await.unwrap(), StatusCode::FORBIDDEN);
    assert!(denied("role_id", doomed).await);

    // By someone who is a manager no longer.
    let (cat, _) = member(&r.app, &r.owner, &r.server, "cat").await;
    assert_eq!(put(&r.app, &r.owner, &r.ch, json!({ "user_id": cat }), 0, crate::perms::ADD_REACTIONS).await, StatusCode::OK);
    let pause = crate::structure::pause::next(WAITING, &r.ch);
    let write = r.clear(json!({ "user_id": cat }));
    held(&pause).await;
    assert_eq!(send(&r.app, "DELETE", &format!("/api/servers/{}/members/{}/roles/{}", r.server, r.mgr_id, r.mgr_role), Some(&r.owner), None).await.0, StatusCode::OK);
    pause.go.notify_one();
    assert_eq!(write.await.unwrap(), StatusCode::FORBIDDEN);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel_permission_overrides WHERE user_id = $1").bind(&cat).fetch_one(&r.state.db).await.unwrap();
    assert_eq!(rows, 1);
}

/// Approving a request of someone who is a member already (they came in by another invite)
/// brings nothing back, so it cannot take away what their leaving at that moment keeps.
#[tokio::test]
async fn approving_a_member_does_not_race_their_leaving() {
    let r = Race::new().await;
    let (id, token) = r.muted_member("bob").await;
    sqlx::query("INSERT INTO join_requests (id, server_id, user_id, status, created_at, updated_at) VALUES ('jr', $1, $2, 'pending', 0, 0)").bind(&r.server).bind(&id).execute(&r.state.db).await.unwrap();
    sqlx::query("INSERT INTO carried_denials (server_id, user_id, channel_id, deny, created_at) VALUES ($1, $2, $3, 512, 0)").bind(&r.server).bind(&id).bind(&r.ch).execute(&r.state.db).await.unwrap();
    let pause = crate::structure::pause::next("reapply_carried_denials: read", &id);
    let mut approve = request(&r.app, "POST", format!("/api/servers/{}/join-requests/{id}/approve", r.server), &r.owner, None);
    let early = tokio::select! {
        done = &mut approve => Some(done.unwrap()),
        () = pause.reached.notified() => None,
    };
    let mut leave = r.remove("leave", &id, &token);
    let left = tokio::time::timeout(std::time::Duration::from_millis(700), &mut leave).await;
    pause.go.notify_one();
    // (Not reached above: the rejoin below gets there, and goes straight on.)
    let status = match early {
        Some(s) => s,
        None => approve.await.unwrap(),
    };
    assert_eq!(status, StatusCode::OK);
    let status = match left {
        Ok(done) => done.unwrap(),
        Err(_) => leave.await.unwrap(),
    };
    assert_eq!(status, StatusCode::OK);
    r.back("leave", &id, &token).await;
    assert!(!r.may_send(&id).await, "rejoined unmuted");
}
