//! Channel keys go to the channel's readers only (`member-devices?channel_id=…`): a member who may
//! not read a private channel is not in its key audience, and may not ask who is. The old,
//! unscoped call is unchanged for older apps.

use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};

use crate::accounts_tests::{b64, first_device};
use crate::audit_tests::{hosted, member};
use crate::perms;
use crate::tests::{send, test_state};

/// The user ids a member-devices answer lists (one per device), sorted and deduplicated.
fn users(body: &Value) -> Vec<String> {
    let mut v: Vec<String> = body["devices"].as_array().unwrap().iter().map(|d| d["user_id"].as_str().unwrap().to_string()).collect();
    v.sort();
    v.dedup();
    v
}

fn sorted(mut v: Vec<&str>) -> Vec<String> {
    v.sort_unstable();
    v.into_iter().map(str::to_string).collect()
}

async fn put_override(app: &Router, owner: &str, channel: &str, target: Value, allow: i64, deny: i64) {
    let mut body = target;
    body["allow"] = json!(allow);
    body["deny"] = json!(deny);
    let (status, res) = send(app, "PUT", &format!("/api/channels/{channel}/overrides"), Some(owner), Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{res}");
}

async fn everyone_role(app: &Router, owner: &str, server: &str) -> String {
    let (_, roles) = send(app, "GET", &format!("/api/servers/{server}/roles"), Some(owner), None).await;
    roles["roles"].as_array().unwrap().iter().find(|r| r["is_default"] == true).unwrap()["role_id"].as_str().unwrap().to_string()
}

async fn role(app: &Router, owner: &str, server: &str, permissions: i64, assignee: &str) -> String {
    let (status, res) =
        send(app, "POST", &format!("/api/servers/{server}/roles"), Some(owner), Some(json!({ "name_ciphertext": b64(b"r"), "permissions": permissions, "position": 1 }))).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let id = res["role_id"].as_str().unwrap().to_string();
    let (status, res) = send(app, "PUT", &format!("/api/servers/{server}/members/{assignee}/roles/{id}"), Some(owner), None).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    id
}

#[tokio::test]
async fn member_devices_for_a_channel_lists_its_readers_only() {
    let state = test_state().await;
    let (app, owner_id, owner, server, public) = hosted(&state).await;
    first_device(&app, &owner).await;
    let mut ids = vec![owner_id.clone()];
    let mut tokens = Vec::new();
    for name in ["bob", "carol", "dave", "erin"] {
        let (id, token) = member(&app, &owner, &server, name).await;
        first_device(&app, &token).await;
        ids.push(id);
        tokens.push(token);
    }
    let (bob, carol, dave, erin) = (&ids[1], &ids[2], &ids[3], &ids[4]);
    let (bob_t, carol_t, dave_t, erin_t) = (&tokens[0], &tokens[1], &tokens[2], &tokens[3]);

    // A private channel: @everyone may not read it. Bob may (user override), dave's role may
    // (role override), erin is an administrator (overrides do not apply to her).
    let (_, c) = send(&app, "POST", &format!("/api/servers/{server}/channels"), Some(&owner), Some(json!({ "name_ciphertext": b64(b"p"), "type": "text", "is_private": true }))).await;
    let private = c["channel_id"].as_str().unwrap().to_string();
    let everyone = everyone_role(&app, &owner, &server).await;
    put_override(&app, &owner, &private, json!({ "role_id": everyone }), 0, perms::READ_MESSAGES).await;
    put_override(&app, &owner, &private, json!({ "user_id": bob }), perms::READ_MESSAGES, 0).await;
    let readers = role(&app, &owner, &server, 0, dave).await;
    put_override(&app, &owner, &private, json!({ "role_id": readers }), perms::READ_MESSAGES, 0).await;
    role(&app, &owner, &server, perms::ADMINISTRATOR, erin).await;

    // The old call, as every app before this one makes it: every member, no echo.
    let (status, old) = send(&app, "GET", &format!("/api/e2ee/member-devices?server_id={server}"), Some(carol_t), None).await;
    assert_eq!(status, StatusCode::OK, "{old}");
    assert_eq!(users(&old), sorted(ids.iter().map(String::as_str).collect()));
    assert!(old.get("channel_id").is_none() && old.get("need").is_none());

    // Scoped: the owner, bob, dave (role) and erin (administrator); never carol.
    let path = format!("/api/e2ee/member-devices?server_id={server}&channel_id={private}");
    let expected = sorted(vec![&owner_id, bob, dave, erin]);
    for (who, token) in [("owner", &owner), ("bob", bob_t), ("dave", dave_t), ("erin", erin_t)] {
        let (status, body) = send(&app, "GET", &path, Some(token), None).await;
        assert_eq!(status, StatusCode::OK, "{who}: {body}");
        assert_eq!(users(&body), expected, "{who}");
        assert_eq!((body["channel_id"].as_str(), body["need"].as_str()), (Some(private.as_str()), Some("read")));
    }
    // The answer is the message route's own gate, member by member.
    let all_tokens: Vec<&String> = std::iter::once(&owner).chain(tokens.iter()).collect();
    for (user, token) in ids.iter().zip(all_tokens) {
        let p = crate::structure::effective_permissions(&state, &server, user, Some(&private)).await.unwrap();
        assert_eq!(perms::has_permission(p, perms::READ_MESSAGES), expected.contains(user), "{user}");
        let (status, _) = send(&app, "GET", &format!("/api/channels/{private}/messages"), Some(token), None).await;
        assert_eq!(status == StatusCode::OK, expected.contains(user), "{user}: message route");
    }
    // A member who may not read the channel may not ask who can.
    let (status, _) = send(&app, "GET", &path, Some(carol_t), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A public channel lists everyone, scoped or not.
    let (status, body) = send(&app, "GET", &format!("/api/e2ee/member-devices?server_id={server}&channel_id={public}"), Some(carol_t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(users(&body), users(&old));

    // Voice keys exist only for voice channels: `need=voice` on a text channel is refused, so it
    // cannot list who could connect to a channel the caller may not read.
    let (status, _) = send(&app, "GET", &format!("{path}&need=voice"), Some(carol_t), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // On a voice channel they follow Connect, not Read: carol may join a call she may not read.
    let (_, v) = send(&app, "POST", &format!("/api/servers/{server}/channels"), Some(&owner), Some(json!({ "name_ciphertext": b64(b"v"), "type": "voice", "is_private": true }))).await;
    let voice = v["channel_id"].as_str().unwrap().to_string();
    put_override(&app, &owner, &voice, json!({ "role_id": everyone }), 0, perms::READ_MESSAGES).await;
    let (status, body) = send(&app, "GET", &format!("/api/e2ee/member-devices?server_id={server}&channel_id={voice}&need=voice"), Some(carol_t), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(users(&body).contains(carol));
    assert_eq!(body["need"], "voice");

    // A deliberate send-only "drop box": the channel itself allows carol to send but not read.
    // A sender has to key the readers to post, so carol may ask; the answer never includes her.
    // (Next version: never on @everyone — the host refuses a Send allow on the default role.)
    // (The private channel above denies only Read: carol keeps Send from the server's roles, and
    // was refused above, so a channel made private that way does not show its readers.)
    let (_, d) = send(&app, "POST", &format!("/api/servers/{server}/channels"), Some(&owner), Some(json!({ "name_ciphertext": b64(b"d"), "type": "text", "is_private": true }))).await;
    let dropbox = d["channel_id"].as_str().unwrap().to_string();
    let (status, _) = send(&app, "PUT", &format!("/api/channels/{dropbox}/overrides"), Some(&owner),
        Some(json!({ "role_id": everyone, "allow": perms::SEND_MESSAGES, "deny": perms::READ_MESSAGES }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a Send allow on @everyone");
    put_override(&app, &owner, &dropbox, json!({ "role_id": everyone }), 0, perms::READ_MESSAGES).await;
    put_override(&app, &owner, &dropbox, json!({ "user_id": carol }), perms::SEND_MESSAGES, 0).await;
    let (status, body) = send(&app, "GET", &format!("/api/e2ee/member-devices?server_id={server}&channel_id={dropbox}"), Some(carol_t), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!users(&body).contains(carol), "a sender who may not read gets no key");
    assert!(users(&body).contains(&owner_id));

    // Bob's access is taken away: he drops out at once, and may no longer ask.
    put_override(&app, &owner, &private, json!({ "user_id": bob }), 0, perms::READ_MESSAGES).await;
    let (_, body) = send(&app, "GET", &path, Some(&owner), None).await;
    assert!(!users(&body).contains(bob));
    let (status, _) = send(&app, "GET", &path, Some(bob_t), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // …and is back when it is given again.
    put_override(&app, &owner, &private, json!({ "user_id": bob }), perms::READ_MESSAGES, 0).await;
    let (_, body) = send(&app, "GET", &path, Some(&owner), None).await;
    assert!(users(&body).contains(bob));

    // Malformed asks.
    for (bad, want) in [
        (format!("{path}&need=everything"), StatusCode::BAD_REQUEST),
        (format!("/api/e2ee/member-devices?server_id={server}&need=read"), StatusCode::BAD_REQUEST),
        (format!("/api/e2ee/member-devices?server_id={server}&channel_id=nope"), StatusCode::NOT_FOUND),
    ] {
        let (status, _) = send(&app, "GET", &bad, Some(&owner), None).await;
        assert_eq!(status, want, "{bad}");
    }
}

/// A channel of ANOTHER server cannot be used to read this server's members against it, nor
/// the reverse: the channel must belong to the server asked about.
#[tokio::test]
async fn member_devices_refuses_a_channel_of_another_server() {
    let state = test_state().await;
    let (app, _owner_id, owner, server, _channel) = hosted(&state).await;
    let (other_server, other_channel) = crate::accounts_tests::space(&app, &owner).await;
    assert_ne!(server, other_server);
    let (status, _) = send(&app, "GET", &format!("/api/e2ee/member-devices?server_id={server}&channel_id={other_channel}"), Some(&owner), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
