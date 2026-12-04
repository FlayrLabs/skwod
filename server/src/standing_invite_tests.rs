//! 0.55 hotfix: one standing invite link per server. Never expires, no use limit, but everyone it
//! brings in waits for approval and the pending-signup cap still holds. Made on first ask, Reset
//! and Turn off; only for Manage Invites, Administrator and the owner.

use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};

use crate::audit_tests::{hosted, join_as, member, waiting};
use crate::tests::{send, test_state};

async fn standing(app: &Router, token: &str, server: &str) -> (StatusCode, Value) {
    send(app, "GET", &format!("/api/servers/{server}/standing-invite"), Some(token), None).await
}

async fn reset(app: &Router, token: &str, server: &str) -> (StatusCode, Value) {
    send(app, "POST", &format!("/api/servers/{server}/standing-invite/reset"), Some(token), Some(json!({}))).await
}

async fn turn_off(app: &Router, token: &str, server: &str) -> (StatusCode, Value) {
    send(app, "DELETE", &format!("/api/servers/{server}/standing-invite"), Some(token), None).await
}

/// A role with `permissions`, given to `user`.
async fn grant(app: &Router, owner: &str, server: &str, user: &str, permissions: i64, position: i64) {
    let (status, body) = send(app, "POST", &format!("/api/servers/{server}/roles"), Some(owner),
        Some(json!({ "name_ciphertext": "cg==", "permissions": permissions, "position": position }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let role = body["role_id"].as_str().unwrap();
    let status = send(app, "PUT", &format!("/api/servers/{server}/members/{user}/roles/{role}"), Some(owner), None).await.0;
    assert_eq!(status, StatusCode::OK);
}

fn code_of(v: &Value) -> String {
    v["code"].as_str().unwrap_or_else(|| panic!("no code: {v}")).to_string()
}

#[tokio::test]
async fn made_on_first_ask_never_expires_and_stays_the_same() {
    let state = test_state().await;
    let (app, _owner, host, server, _) = hosted(&state).await;
    let (status, first) = standing(&app, &host, &server).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let code = code_of(&first);
    assert_eq!((first["enabled"].as_bool(), code.len()), (Some(true), 8), "{first}");
    assert!(first["expires_at"].is_null() && first["max_uses"].is_null() && first["requires_approval"] == true, "{first}");
    assert_eq!(code_of(&standing(&app, &host, &server).await.1), code, "the same link every time");
    let row: (Option<i64>, Option<i64>, String, i64) =
        sqlx::query_as("SELECT expires_at, max_uses, kind, requires_approval FROM invites WHERE code = $1").bind(&code).fetch_one(&state.db).await.unwrap();
    assert_eq!(row, (None, None, "code".to_string(), 1), "no expiry, no use limit, approval needed");
    let (_, list) = send(&app, "GET", &format!("/api/servers/{server}/invites"), Some(&host), None).await;
    let listed: Vec<&Value> = list["invites"].as_array().unwrap().iter().filter(|i| i["standing"] == true).collect();
    assert!(listed.len() == 1 && listed[0]["code"] == code.as_str(), "{list}");
    // The ordinary 7-day invites are untouched.
    let (_, week) = send(&app, "POST", &format!("/api/servers/{server}/invites"), Some(&host), Some(json!({ "kind": "code" }))).await;
    assert!(week["expires_at"].as_i64().is_some(), "{week}");
}

#[tokio::test]
async fn only_invite_managers_administrators_and_the_owner() {
    use crate::perms::{ADMINISTRATOR, MANAGE_INVITES, MANAGE_ROLES};
    let state = test_state().await;
    let (app, _owner, host, server, _) = hosted(&state).await;
    let code = code_of(&standing(&app, &host, &server).await.1);
    let (_, plain) = member(&app, &host, &server, "plain").await;
    let (mod_id, moderator) = member(&app, &host, &server, "roles").await;
    grant(&app, &host, &server, &mod_id, MANAGE_ROLES, 10).await;
    for who in [&plain, &moderator] {
        let (status, body) = standing(&app, who, &server).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.get("code").is_none(), "no code to the refused: {body}");
        assert_eq!(reset(&app, who, &server).await.0, StatusCode::FORBIDDEN);
        assert_eq!(turn_off(&app, who, &server).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(code_of(&standing(&app, &host, &server).await.1), code, "nothing a refused member did changed it");

    let (inv_id, inviter) = member(&app, &host, &server, "inviter").await;
    grant(&app, &host, &server, &inv_id, MANAGE_INVITES, 11).await;
    let (admin_id, admin) = member(&app, &host, &server, "admin").await;
    grant(&app, &host, &server, &admin_id, ADMINISTRATOR, 12).await;
    for who in [&inviter, &admin] {
        let (status, body) = standing(&app, who, &server).await;
        assert_eq!((status, code_of(&body)), (StatusCode::OK, code.clone()), "{body}");
    }
    let (status, body) = reset(&app, &admin, &server).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(code_of(&body), code);
    assert_eq!(turn_off(&app, &inviter, &server).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_newcomer_waits_for_approval() {
    let state = test_state().await;
    let (app, _owner, host, server, _) = hosted(&state).await;
    let code = code_of(&standing(&app, &host, &server).await.1);
    let (newcomer, token) = waiting(&app, &code, "newcomer").await;
    let (_, servers) = send(&app, "GET", "/api/servers", Some(&token), None).await;
    assert!(!servers.to_string().contains(&server), "not a member before approval: {servers}");
    let (_, requests) = send(&app, "GET", &format!("/api/servers/{server}/join-requests"), Some(&host), None).await;
    assert!(requests.to_string().contains(&newcomer), "{requests}");
    let status = send(&app, "POST", &format!("/api/servers/{server}/join-requests/{newcomer}/approve"), Some(&host), Some(json!({}))).await.0;
    assert_eq!(status, StatusCode::OK);
    let (_, servers) = send(&app, "GET", "/api/servers", Some(&token), None).await;
    assert!(servers.to_string().contains(&server), "{servers}");
}

#[tokio::test]
async fn the_pending_cap_still_holds() {
    let mut state = test_state().await;
    state.invite_pending_signups = 2;
    let (app, _owner, host, server, _) = hosted(&state).await;
    let code = code_of(&standing(&app, &host, &server).await.1);
    waiting(&app, &code, "wait1").await;
    waiting(&app, &code, "wait2").await;
    let (status, refused) = join_as(&app, "wait3", &code).await;
    assert_eq!((status, refused["error"].as_str()), (StatusCode::FORBIDDEN, Some(crate::join::INVITE_FULL)));
    let (_, now) = standing(&app, &host, &server).await;
    assert_eq!((now["waiting"].as_i64(), now["waiting_cap"].as_i64(), now["waiting_full"].as_bool()), (Some(2), Some(2), Some(true)), "{now}");
}

#[tokio::test]
async fn reset_kills_the_old_link_and_turn_off_stays_off() {
    let state = test_state().await;
    let (app, _owner, host, server, _) = hosted(&state).await;
    let old = code_of(&standing(&app, &host, &server).await.1);
    let (status, body) = reset(&app, &host, &server).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let new = code_of(&body);
    assert_ne!(new, old);
    assert_eq!(join_as(&app, "late", &old).await.0, StatusCode::FORBIDDEN, "the old link is dead");
    assert_eq!(code_of(&standing(&app, &host, &server).await.1), new);
    waiting(&app, &new, "fresh").await;

    let (status, off) = turn_off(&app, &host, &server).await;
    assert_eq!((status, off["enabled"].as_bool()), (StatusCode::OK, Some(false)), "{off}");
    assert_eq!(join_as(&app, "after", &new).await.0, StatusCode::FORBIDDEN, "off kills the link");
    let (status, still) = standing(&app, &host, &server).await;
    assert_eq!((status, still["enabled"].as_bool()), (StatusCode::OK, Some(false)), "asking again makes nothing: {still}");
    assert!(still["code"].is_null(), "{still}");
    let live: i64 = sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM invites WHERE server_id = $1 AND standing = 1 AND status = 'active'")
        .bind(&server).fetch_one(&state.db).await.unwrap();
    assert_eq!(live, 0);

    // Reset turns it back on, with a code never used before.
    let (status, back) = reset(&app, &host, &server).await;
    assert_eq!((status, back["enabled"].as_bool()), (StatusCode::OK, Some(true)), "{back}");
    let again = code_of(&back);
    assert!(again != new && again != old);
    assert_eq!(code_of(&standing(&app, &host, &server).await.1), again);
}

#[tokio::test]
async fn one_live_link_per_server() {
    let state = test_state().await;
    let (app, _owner, host, server, _) = hosted(&state).await;
    let code = code_of(&standing(&app, &host, &server).await.1);
    // The database itself refuses a second live standing link for the server.
    let second = sqlx::query(
        "INSERT INTO invites (id, server_id, inviter_id, code, kind, requires_approval, status, standing, created_at, updated_at)
         SELECT 'x2', server_id, inviter_id, 'ZZZZZZZZ', 'code', 1, 'active', 1, 0, 0 FROM invites WHERE code = $1",
    )
    .bind(&code)
    .execute(&state.db)
    .await;
    assert!(second.is_err(), "a second live standing link must be refused");
}
