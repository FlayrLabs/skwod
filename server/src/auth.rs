//! Auth: signup, login, logout, sessions.
//!
//! - Passwords: Argon2id, PHC string at rest (`users.password_hash`).
//! - Sessions: 32 random bytes, hex-encoded bearer token; only its SHA-256 lives in the DB.
//!   A session **slides**: every use pushes its expiry out to `session_ttl` (30 days) from now,
//!   capped at `session_max` (1 year) after the sign-in it descends from. Someone who opens the
//!   app now and then stays signed in; a token nobody uses dies after 30 days; and nothing
//!   outlives a year without the password. `POST /api/auth/rotate` swaps the token for a fresh
//!   one (same sign-in, same absolute limit); clients do that every week or so, so a token
//!   copied out of a backup stops working soon after.
//! - Join-code gating (see `join.rs`): the first account needs the owner setup code, everyone
//!   after it an invite (or nothing, if the host set `SKWOD_OPEN_SIGNUP`). Payment is not a
//!   server concern (mobile = store IAP).

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::{Json, Router};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ApiError;
use crate::state::{new_id, now_ms, AppState};

/// The expiry is only rewritten when it has drifted this far from "ttl from now" — so a busy
/// client costs one extra column write an hour, not one per request.
const SLIDE_SLACK_MS: i64 = 60 * 60 * 1000;
/// A session's use is written down at most this often.
const TOUCH_EVERY_MS: i64 = 60 * 1000;
/// After the use of a session could not be written, none is for this long: with the database
/// locked, each try takes a connection for 5 seconds.
pub(crate) const TOUCH_PAUSE_MS: i64 = 5 * 1000;
/// See [`rotate`].
pub const ROTATION_KEY_HEADER: &str = "x-skwod-rotation-key";
/// After a rotation the previous token keeps working this long, for requests already in flight
/// and for a client that never saw the response.
pub const ROTATE_GRACE_MS: i64 = 5 * 60 * 1000;

pub fn routes() -> Router<AppState> {
    use axum::routing::{delete, get, post};
    Router::new()
        .route("/signup", post(signup))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/rotate", post(rotate))
        .route("/password", post(change_password))
        .route("/me", get(me))
        .route("/capabilities", axum::routing::put(put_capabilities))
        .route("/users", get(list_users))
        .route("/users/:user_id", delete(delete_user))
        // Unauthenticated routes that take JSON: the default cap (2 MB) is two orders of
        // magnitude more than any of them needs (audit M-1).
        .layer(axum::extract::DefaultBodyLimit::max(AUTH_BODY_LIMIT))
}

/// Guard: the caller must be the instance owner (the bootstrap account).
async fn require_owner(state: &AppState, auth: &AuthUser) -> Result<(), ApiError> {
    let owner: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value FROM instance_secrets WHERE name = 'owner_user_id'")
            .fetch_optional(&state.db)
            .await?;
    if owner.as_deref() != Some(auth.user_id.as_bytes()) {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

/// Instance-owner-only: every account on this server — including ones that signed up but never
/// joined a space — so the host can manage stranded or forgotten accounts. Usernames are the
/// public login identity; nothing E2EE is exposed.
async fn list_users(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_owner(&state, &auth).await?;
    let rows: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT p.id, p.username, u.created_at,
                CAST(CASE WHEN EXISTS(SELECT 1 FROM server_members sm WHERE sm.user_id = p.id) THEN 1 ELSE 0 END AS BIGINT)
         FROM profiles p JOIN users u ON u.id = p.id
         WHERE u.kind = 'user'
         ORDER BY u.created_at",
    )
    .fetch_all(&state.db)
    .await?;
    let users: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(id, username, created_at, is_member)| {
            serde_json::json!({ "user_id": id, "username": username, "created_at": created_at, "is_member": is_member == 1 })
        })
        .collect();
    Ok(Json(serde_json::json!({ "users": users })))
}

/// Delete an account entirely: the instance owner can delete anyone (forgot password, abuse), and
/// any non-owner can delete THEMSELF ("delete all my data"). The `users` row is the cascade root —
/// profile, sessions, devices, memberships, and messages all go with it, and the username is freed.
/// The owner can never be deleted (that would orphan the instance).
///
/// Irreversible, so a session token alone is not enough: once the CALLER's account has a device,
/// the request must carry a proof signed by one of its devices over exactly this deletion
/// (`delete-account`, the account being deleted), from the session bound to that device — the
/// same rule as `change_password`. A stolen or unbound token (password-only login, a token out
/// of an old backup) deletes nothing.
///
/// `?ban=1` (the instance owner, deleting someone else): an instance-level ban that survives
/// re-signup as far as a server that stores no addresses can make one. The account's username
/// and its devices' identity keys are remembered as banned (`instance_bans`), and the invite
/// the account signed up with is revoked — the code that let the person in lets nobody else
/// in either. Without it a deleted account simply signed up again with the same code.
async fn delete_user(
    State(state): State<AppState>,
    auth: AuthUser,
    headers: axum::http::HeaderMap,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    axum::extract::Query(q): axum::extract::Query<DeleteUserQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.limiter.check(&format!("delete_user:{}", auth.user_id), 20, crate::limiter::HOUR)?;
    let is_self = user_id == auth.user_id;
    if !is_self {
        require_owner(&state, &auth).await?;
    }
    let devices: i64 = sqlx::query_scalar("SELECT count(*) FROM user_devices WHERE user_id = $1").bind(&auth.user_id).fetch_one(&state.db).await?;
    if devices > 0 {
        crate::keydir::device_authority(&state, &auth, &headers, "delete-account", &user_id, b"").await?;
    }
    let owner: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value FROM instance_secrets WHERE name = 'owner_user_id'")
            .fetch_optional(&state.db)
            .await?;
    if owner.as_deref() == Some(user_id.as_bytes()) {
        return Err(ApiError::BadRequest("the owner's account can't be deleted"));
    }
    // A skwod goes with its owner's account, for everyone in it. Nobody takes their friends'
    // messages along by deleting their own account: they shut the skwod down first. (The host
    // deleting someone else decides about both.)
    if is_self {
        let owned: i64 = sqlx::query_scalar("SELECT count(*) FROM servers WHERE owner_id = $1").bind(&user_id).fetch_one(&state.db).await?;
        if owned > 0 {
            return Err(ApiError::BadRequest("you own a server here, and deleting your account would delete it for everyone in it; delete that server first"));
        }
    }
    let member_of: Vec<String> = sqlx::query_scalar("SELECT server_id FROM server_members WHERE user_id = $1").bind(&user_id).fetch_all(&state.db).await?;
    // The servers that go with this account, and who is in them, read before they are gone (as in
    // `structure::delete_server`): on a deleted server's own topic nobody hears anything.
    let left_behind: Vec<(String, String)> =
        sqlx::query_as("SELECT m.server_id, m.user_id FROM server_members m JOIN servers s ON s.id = m.server_id WHERE s.owner_id = $1 AND m.user_id <> $2")
            .bind(&user_id)
            .bind(&user_id)
            .fetch_all(&state.db)
            .await?;
    // The bots this account made go with it (their accounts, everywhere).
    crate::bots::remove_bots_where(&state, "creator_id", &user_id).await?;
    let ban = q.ban.unwrap_or(0) != 0 && !is_self;
    let now = now_ms();
    let mut tx = crate::state::begin_write(&state.db).await?;
    if !lock_account(&mut tx, &user_id).await? {
        return Err(ApiError::NotFound);
    }
    let mut invite_revoked = false;
    if ban {
        let username: Option<String> = sqlx::query_scalar("SELECT username FROM profiles WHERE id = $1").bind(&user_id).fetch_optional(&mut *tx).await?;
        let identities: Vec<Vec<u8>> = sqlx::query_scalar("SELECT identity_key FROM user_devices WHERE user_id = $1").bind(&user_id).fetch_all(&mut *tx).await?;
        let banned = username.iter().map(|u| ("username", u.as_bytes().to_vec())).chain(identities.into_iter().map(|k| ("identity_key", k)));
        for (kind, value) in banned {
            sqlx::query("INSERT INTO instance_bans (kind, value, created_at) VALUES ($1, $2, $3) ON CONFLICT (kind, value) DO NOTHING")
                .bind(kind)
                .bind(value)
                .bind(now)
                .execute(&mut *tx)
                .await?;
        }
        invite_revoked = sqlx::query("UPDATE invites SET status = 'revoked', updated_at = $1 WHERE status = 'active' AND id IN (SELECT invite_id FROM invite_signups WHERE user_id = $2)")
            .bind(now)
            .bind(&user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            > 0;
    }
    // A server's standing invite is the server's, not of whoever opened it first: its owner's
    // from now on, or it (and the count of who is waiting on it) would go with this account.
    sqlx::query("UPDATE invites SET inviter_id = (SELECT owner_id FROM servers WHERE id = invites.server_id) WHERE inviter_id = $1 AND standing = 1")
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    let res = sqlx::query("DELETE FROM users WHERE id = $1").bind(&user_id).execute(&mut *tx).await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    tx.commit().await?;
    for (server_id, member) in &left_behind {
        state.rt.publish(&crate::rt::user_topic(member), "server_deleted", serde_json::json!({ "server_id": server_id }));
        state.rt.publish(&crate::rt::user_topic(member), "revoke", serde_json::json!({ "server_id": server_id }));
    }
    // As when a member is removed: the others' apps drop them and change the keys they held, and
    // what they still have open stops.
    for server_id in &member_of {
        state.rt.publish(&crate::rt::server_topic(server_id), "member_removed", serde_json::json!({ "user_id": user_id }));
        state.rt.publish(&crate::rt::user_topic(&user_id), "revoke", serde_json::json!({ "server_id": server_id }));
    }
    // A bot made while this ran lost its bot row with the account (cascade): its account goes too.
    crate::bots::sweep_orphans(&state).await?;
    Ok(Json(serde_json::json!({ "success": true, "banned": ban, "invite_revoked": invite_revoked })))
}

#[derive(Deserialize)]
pub struct DeleteUserQuery {
    /// Owner only: also ban what identifies the account (see [`delete_user`]).
    pub ban: Option<u8>,
}

/// Is this value under an instance-level ban (`kind` = `username` or `identity_key`)?
pub(crate) async fn instance_banned(state: &AppState, kind: &str, value: &[u8]) -> Result<bool, ApiError> {
    let hit: Option<i64> = sqlx::query_scalar("SELECT 1 FROM instance_bans WHERE kind = $1 AND value = $2").bind(kind).bind(value).fetch_optional(&state.db).await?;
    Ok(hit.is_some())
}

// ---- extractor ----

/// The authenticated caller. Extracting it enforces a valid, unexpired bearer token.
pub struct AuthUser {
    pub user_id: String,
    /// The device this session speaks for, once it registered, restored or proved one
    /// (`keydir::bind_session`). A bound session may only act as that device.
    pub device_id: Option<String>,
    /// The generation of that device this session was bound at — recorded by the server.
    pub device_generation: Option<i64>,
    /// SHA-256 of the bearer token (the session's key).
    pub session_hash: Vec<u8>,
}

pub(crate) fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Resolve a bearer token to its user, and slide the session's expiry (see the module docs).
/// `Unauthorized` when there is no such session or it has expired.
pub(crate) async fn authenticate(state: &AppState, token: &str) -> Result<String, ApiError> {
    touch_current_session(state, &token_hash(token)).await?.ok_or(ApiError::Unauthorized)
}

/// Whose a session is: the user, the device it is bound to and that device's generation then.
type SessionOf = (String, Option<String>, Option<i64>);
/// The same, whether the session was ever used, and when last.
type SessionRead = (String, Option<String>, Option<i64>, i64, i64);

/// Mark the session behind `hash` as used now; returns its user while it is still valid, and
/// the device the session is bound to (if any). Says nothing about whether that install may
/// still act: callers go through [`touch_current_session`] or the [`AuthUser`] extractor.
pub(crate) async fn touch_session_device(state: &AppState, hash: &[u8]) -> Result<Option<(String, Option<String>, Option<i64>)>, ApiError> {
    let now = now_ms();
    let ttl = state.session_ttl_ms;
    // Read first. On SQLite every write waits its turn behind all others, also one that changes
    // nothing, and this runs for every request: a token that is no session must not wait there
    // (nor hold a connection meanwhile), and neither must a session used a moment ago.
    let read: Option<SessionRead> = sqlx::query_as(
        "SELECT user_id, device_id, device_generation, used, last_used_at FROM sessions
          WHERE token_hash = $1 AND expires_at > $2 AND superseded = 0",
    )
    .bind(hash)
    .bind(now)
    .fetch_optional(&state.db)
    .await?;
    let Some((user_id, device_id, generation, used, last_used_at)) = read else {
        return superseded_user(state, hash, now).await;
    };
    if used == 1 && last_used_at > now - TOUCH_EVERY_MS.min(ttl / 10) {
        return Ok(Some((user_id, device_id, generation)));
    }
    // Somebody's could not be written a moment ago: this one is not tried. (One time for the whole
    // host. What was read lets them in, as it does when the write is not due.)
    if !may_note_use(state, now) {
        return Ok(Some((user_id, device_id, generation)));
    }
    // The write has the same conditions again, and it decides: a session that ended since it was
    // read is not let in.
    //
    // new expiry = min(now + ttl, origin + max), and never earlier than the current one (a
    // rotated-away token is left to run out its grace period).
    let touched: Result<Option<SessionOf>, sqlx::Error> = sqlx::query_as(
        "UPDATE sessions SET last_used_at = $1, used = 1,
                expires_at = CASE
                    WHEN expires_at - $1 > $2 - $3 THEN expires_at
                    WHEN origin_at + $4 < $1 + $2 THEN CASE WHEN origin_at + $4 > expires_at THEN origin_at + $4 ELSE expires_at END
                    ELSE $1 + $2 END
          WHERE token_hash = $5 AND expires_at > $1 AND superseded = 0
         RETURNING user_id, device_id, device_generation",
    )
    .bind(now)
    .bind(ttl)
    .bind(SLIDE_SLACK_MS.min(ttl / 2))
    .bind(state.session_max_ms)
    .bind(hash)
    .fetch_optional(&state.db)
    .await;
    if touched.is_ok() {
        use_noted(state);
    }
    match touched {
        Ok(Some(row)) => Ok(Some(row)),
        Ok(None) => superseded_user(state, hash, now).await,
        Err(e) => untouched_session(state, hash, e).await,
    }
}

/// May the use of a session (or of a bot) be written now? Not for a moment after such a write
/// failed, and then ONE request tries it: the rest would each wait for the same lock.
pub(crate) fn may_note_use(state: &AppState, now: i64) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    let failed_at = state.touch_failed_at.load(Relaxed);
    failed_at == 0 || (now.abs_diff(failed_at) >= TOUCH_PAUSE_MS as u64 && state.touch_failed_at.compare_exchange(failed_at, now, Relaxed, Relaxed).is_ok())
}

/// A use was written: the pause is over for everybody.
pub(crate) fn use_noted(state: &AppState) {
    state.touch_failed_at.store(0, std::sync::atomic::Ordering::Relaxed);
}

/// The use of a session could not be written (`failed`: on SQLite, somebody else's write took
/// longer than the busy timeout). Whether the session is valid is then READ, on the conditions of
/// that write, and only what is read lets anybody in; the failure itself says nothing.
///
/// Nothing is written, so the expiry stays where it was: never later than it would have been. A
/// later request tries again.
async fn untouched_session(state: &AppState, hash: &[u8], failed: sqlx::Error) -> Result<Option<SessionOf>, ApiError> {
    // The time now, not when the write began: it may have waited for seconds, and a session that
    // ended meanwhile is over.
    let now = now_ms();
    state.touch_failed_at.store(now, std::sync::atomic::Ordering::Relaxed);
    let live = sqlx::query_as("SELECT user_id, device_id, device_generation FROM sessions WHERE token_hash = $1 AND expires_at > $2 AND superseded = 0")
        .bind(hash)
        .bind(now)
        .fetch_optional(&state.db)
        .await?;
    if live.is_some() {
        tracing::warn!(error = %failed, "the use of a session could not be written; a later request does it");
        return Ok(live);
    }
    // Rotated away since it was read, and in its grace: not let in here. It is not over either
    // (told so, the app would sign out): the request fails, and is asked again.
    match superseded_user(state, hash, now).await? {
        Some(_) => Err(failed.into()),
        None => Ok(None),
    }
}

/// A token that was rotated away: valid (without sliding) until its grace period ends.
async fn superseded_user(state: &AppState, hash: &[u8], now: i64) -> Result<Option<(String, Option<String>, Option<i64>)>, ApiError> {
    Ok(sqlx::query_as("SELECT user_id, device_id, device_generation FROM sessions WHERE token_hash = $1 AND expires_at > $2 AND superseded = 1")
        .bind(hash)
        .bind(now)
        .fetch_optional(&state.db)
        .await?)
}

/// Is the install behind a session still one that may act? (Audit H-1.)
///
/// A session is **bound** to a device at the generation that device had when the session
/// registered, restored or proved it (`keydir::bind_session`). The generation goes up when the
/// device is restored onto another install (`keydir::rekey_device`), and the row goes away when
/// the device is removed. From that moment the old install is somebody else's copy — a stolen
/// phone, a clone out of a backup — and it gets NOTHING: not the device-scoped routes
/// (`keydir::require_device_session` always refused those), and not channel history, DM tables,
/// member lists, blobs, voice or the WebSocket either, which used to keep answering.
///
/// - bound, device gone → [`ApiError::DeviceRemoved`];
/// - bound at an older generation → [`ApiError::DeviceSuperseded`];
/// - not bound → allowed, unless the host requires bound sessions
///   (`SKWOD_REQUIRE_BOUND_SESSIONS`) and the account has a device a session could be bound to:
///   then [`ApiError::BindRequired`]. A password alone then reaches only the routes of
///   [`stopped_install_allows`] — enough to link, restore or bind, and nothing else.
pub(crate) async fn install_standing(state: &AppState, user_id: &str, device_id: Option<&str>, generation: Option<i64>) -> Result<(), ApiError> {
    match device_id {
        Some(device_id) => {
            let current: Option<i64> = sqlx::query_scalar("SELECT generation FROM user_devices WHERE user_id = $1 AND device_id = $2")
                .bind(user_id)
                .bind(device_id)
                .fetch_optional(&state.db)
                .await?;
            match (current, generation) {
                (None, _) => Err(ApiError::DeviceRemoved),
                (Some(current), Some(bound)) if bound == current => Ok(()),
                (Some(_), _) => Err(ApiError::DeviceSuperseded),
            }
        }
        None if state.require_bound_sessions => {
            // A `legacy_unbound` row (registered before sessions were bound) may still be
            // claimed by its install; until every device of the account has been, an unbound
            // session is that install's only way in.
            let bindable: i64 = sqlx::query_scalar("SELECT count(*) FROM user_devices WHERE user_id = $1 AND legacy_unbound = 0").bind(user_id).fetch_one(&state.db).await?;
            let legacy: i64 = sqlx::query_scalar("SELECT count(*) FROM user_devices WHERE user_id = $1 AND legacy_unbound <> 0").bind(user_id).fetch_one(&state.db).await?;
            if bindable > 0 && legacy == 0 {
                Err(ApiError::BindRequired)
            } else {
                Ok(())
            }
        }
        None => Ok(()),
    }
}

/// What a session that fails [`install_standing`] may still reach: how it learns why it
/// stopped (`/auth/me`, its own device list), and how an install becomes current — proving it
/// is the current install after all (`bind`), asking for a recovery (`rekey`, with the
/// recovery-key challenge), or being linked again as a NEW device (`link-requests`,
/// `register`). Each of those routes authenticates the install by itself. Deny by default.
pub(crate) fn stopped_install_allows(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    let path = path.trim_end_matches('/');
    if method == Method::GET {
        return matches!(path, "/api/auth/me" | "/api/e2ee/devices" | "/api/e2ee/trust-root")
            // The instance's public identity only, named one by one like the waiting room's:
            // a removed or superseded install used to read every `/api/instance/*` route, the
            // LAN-discovery key included (audit 2026-12-03, L13).
            || path.strip_prefix("/api/instance/").is_some_and(|name| crate::admission::PUBLIC_INSTANCE_ROUTES.contains(&name))
            || path.starts_with("/api/updates/")
            || path.strip_prefix("/api/e2ee/link-requests/").is_some_and(|id| !id.is_empty() && !id.contains('/'));
    }
    if method == Method::POST {
        return matches!(path, "/api/e2ee/devices/register" | "/api/e2ee/link-requests" | "/api/e2ee/key-backup/challenge")
            || path
                .strip_prefix("/api/e2ee/devices/")
                .and_then(|rest| rest.split_once('/'))
                .is_some_and(|(id, op)| !id.is_empty() && matches!(op, "rekey" | "bind"));
    }
    false
}

/// The user behind `hash` if the session is live AND its install may act
/// ([`install_standing`]). For everything that authenticates a bearer token without the
/// [`AuthUser`] extractor: the WebSocket, blob downloads, voice. Slides the session.
pub(crate) async fn touch_current_session(state: &AppState, hash: &[u8]) -> Result<Option<String>, ApiError> {
    let Some((user_id, device_id, generation)) = touch_session_device(state, hash).await? else { return Ok(None) };
    install_standing(state, &user_id, device_id.as_deref(), generation).await?;
    Ok(Some(user_id))
}

/// [`touch_current_session`] without sliding the expiry: for re-checks that are not a use of
/// the session by its holder (p2p standing, voice grants). `None` on any failure.
pub(crate) async fn current_session_user(state: &AppState, hash: &[u8]) -> Option<String> {
    let (user_id, device_id, generation): (String, Option<String>, Option<i64>) =
        sqlx::query_as("SELECT user_id, device_id, device_generation FROM sessions WHERE token_hash = $1 AND expires_at > $2")
            .bind(hash)
            .bind(now_ms())
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()?;
    install_standing(state, &user_id, device_id.as_deref(), generation).await.ok()?;
    Some(user_id)
}

#[axum::async_trait]
impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(ApiError::Unauthorized)?;
        let session_hash = token_hash(token);
        let (user_id, device_id, device_generation) = touch_session_device(state, &session_hash).await?.ok_or(ApiError::Unauthorized)?;
        // (Nested routers strip their prefix from `parts.uri`; the original is kept in the
        // extensions.)
        let path = parts.extensions.get::<axum::extract::OriginalUri>().map(|u| u.0.path().to_string()).unwrap_or_else(|| parts.uri.path().to_string());
        // Which install is this? A session of an install that was superseded (the device was
        // restored somewhere else) or removed is refused HERE — on every authenticated route,
        // including ones added later — except the few by which it learns why it stopped or
        // becomes a current install again. Checked before the node gains any p2p standing.
        let mut current = true;
        if let Err(stopped) = install_standing(state, &user_id, device_id.as_deref(), device_generation).await {
            // A session that is merely not bound yet (strict mode) is on its way to a restore:
            // it may also fetch the key backup and ask for a withheld one to be released
            // (restore by approval, `request_backup`, which authenticates the install by its
            // install hash and an approval / the PIN / the hold) — neither of which a
            // superseded or removed install may do.
            let restoring = matches!(stopped, ApiError::BindRequired)
                && matches!(
                    (&parts.method, path.trim_end_matches('/')),
                    (&axum::http::Method::GET, "/api/e2ee/key-backup") | (&axum::http::Method::POST, "/api/e2ee/key-backup/request")
                );
            if !restoring && !stopped_install_allows(&parts.method, &path) {
                return Err(stopped);
            }
            current = false;
        }
        // Over p2p: THIS is what makes a node "signed in" for the connection-slot policy — a
        // token that resolved to a live session, not a header that merely looked like one.
        if let Some(peer) = parts.extensions.get::<crate::client_key::P2pPeer>().filter(|_| current) {
            state.p2p_authenticated.note(state, peer.node_bytes, &user_id, &session_hash).await;
        }
        // The waiting room (`admission.rs`): an account nobody has admitted reaches only the
        // routes it needs to wait and be let in. Checked here so every authenticated route is
        // covered, including ones added later.
        if !crate::admission::waiting_room_allows(&parts.method, &path, &user_id) && !crate::admission::is_admitted(state, &user_id).await? {
            return Err(ApiError::NotAdmitted);
        }
        // Bots (`bots.rs`): a deny-by-default list of routes, the host's and the skwod owner's
        // switches, and the host's rate limits. Nothing for a person.
        crate::bots::session_gate(state, &user_id, &parts.method, &path).await?;
        Ok(AuthUser { user_id, device_id, device_generation, session_hash })
    }
}

// ---- handlers ----

/// The session capability an app sends when it can show a direct-message call ring
/// (`dm_calls.rs`). A session without it is never sent a DM ring: not the realtime event, not
/// the ring list, not a call wake.
pub(crate) const CAP_DM_CALLS: &str = "dm_calls";

/// Capabilities this host knows (bot accounts, direct-message call rings). Anything else an app
/// names is ignored.
const KNOWN_CAPABILITIES: &[&str] = &[crate::bots::CAP_BOTS, CAP_DM_CALLS];

#[derive(Deserialize)]
pub struct Capabilities {
    pub capabilities: Vec<String>,
}

/// `PUT /api/auth/capabilities {capabilities}`: what the calling session's app understands, kept
/// with the session and carried over by [`rotate`]. Replaces what the session said before, so an
/// app sends everything it understands each time; names this host does not know are dropped.
/// Answers the list it kept. An app that does not send `bots` is served member lists without bot
/// accounts (docs/BOTS.md "How a bot gets on the roster"); one that does not send `dm_calls` is
/// never rung for a direct-message call (`dm_calls.rs`).
async fn put_capabilities(State(state): State<AppState>, auth: AuthUser, Json(req): Json<Capabilities>) -> Result<Json<serde_json::Value>, ApiError> {
    if req.capabilities.len() > 32 {
        return Err(ApiError::BadRequest("too many capabilities"));
    }
    let mut known: Vec<&str> = KNOWN_CAPABILITIES.iter().copied().filter(|k| req.capabilities.iter().any(|c| c == k)).collect();
    known.sort_unstable();
    let value = (!known.is_empty()).then(|| known.join(","));
    // Also on the token that replaced this one, if the request was made with a token already
    // rotated (in its grace): otherwise the live session would never get it.
    sqlx::query(
        "UPDATE sessions SET capabilities = $1
          WHERE token_hash = $2 OR token_hash = (SELECT successor_hash FROM sessions WHERE token_hash = $3 AND successor_hash IS NOT NULL)",
    )
    .bind(&value)
    .bind(&auth.session_hash)
    .bind(&auth.session_hash)
    .execute(&state.db)
    .await?;
    Ok(Json(serde_json::json!({ "capabilities": known })))
}

/// Did the session hashed `session_hash` say it understands `capability`? Fails closed: an
/// unknown session or a database error is "no".
pub(crate) async fn session_has(state: &AppState, session_hash: &[u8], capability: &str) -> bool {
    let caps: Result<Option<Option<String>>, sqlx::Error> =
        sqlx::query_scalar("SELECT capabilities FROM sessions WHERE token_hash = $1").bind(session_hash).fetch_optional(&state.db).await;
    matches!(caps, Ok(Some(Some(c))) if c.split(',').any(|x| x.trim() == capability))
}

#[derive(Deserialize)]
pub struct SignupRequest {
    pub username: String,
    pub password: String,
    /// Join code (admin setup code or a server invite). Required once the instance is initialized
    /// (ADR-003), which `skwod run` does to a fresh volume itself: the first signup presents the
    /// owner setup code. Not required after that if the host set `SKWOD_OPEN_SIGNUP`.
    pub join_code: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct SessionResponse {
    pub user_id: String,
    pub token: String,
    pub expires_at: i64,
}

/// Wrong passwords one account takes per minute, from everyone together.
pub(crate) const LOGIN_FAILURES_PER_MINUTE: u32 = 10;
/// Longest password accepted (it is hashed with Argon2; nothing longer is ever legitimate).
const MAX_PASSWORD: usize = 1024;
/// Body limit for the auth routes: a name, a password, a join code.
const AUTH_BODY_LIMIT: usize = 16 * 1024;

pub(crate) fn is_valid_username(u: &str) -> bool {
    valid_username(u)
}

fn valid_username(u: &str) -> bool {
    (3..=32).contains(&u.len())
        && u.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

pub(crate) fn hash_secret(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| ApiError::Internal)
}

/// Argon2 hashes (19 MiB, t=2 each) computed at once by the account routes, process-wide:
/// the machine's cores, at most 4 (audit 2026-12-03, L15: sign-in hashing had no ceiling and
/// ran on the async workers, so a flood of sign-ins from many addresses could starve every
/// other request). The admin page has its own slots (`admin.rs`).
fn hash_slots() -> std::sync::Arc<tokio::sync::Semaphore> {
    static SLOTS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SLOTS
        .get_or_init(|| {
            let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
            std::sync::Arc::new(tokio::sync::Semaphore::new(cores.clamp(1, 4)))
        })
        .clone()
}

/// How long a request waits for an Argon2 slot before it is answered "busy" (429).
const HASH_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Run `work` (an Argon2 hash) on the blocking pool under one of [`hash_slots`]. The slot is
/// held by the blocking task itself, so a client that hangs up does not free it early.
async fn hashing<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, ApiError> {
    let slot = tokio::time::timeout(HASH_WAIT, hash_slots().acquire_owned()).await.map_err(|_| ApiError::RateLimited)?.map_err(|_| ApiError::Internal)?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        work()
    })
    .await
    .map_err(|_| ApiError::Internal)
}

/// [`hash_secret`] off the async workers, under the process-wide ceiling.
pub(crate) async fn hash_secret_async(password: String) -> Result<String, ApiError> {
    hashing(move || hash_secret(&password)).await?
}

/// [`verify_secret`] off the async workers, under the process-wide ceiling.
pub(crate) async fn verify_secret_async(password: String, phc: String) -> Result<bool, ApiError> {
    hashing(move || verify_secret(&password, &phc)).await
}

#[cfg(test)]
pub(crate) fn hash_slots_for_tests() -> std::sync::Arc<tokio::sync::Semaphore> {
    hash_slots()
}

pub(crate) fn verify_secret(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc)
        .map(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
        .unwrap_or(false)
}

pub(crate) async fn create_session(state: &AppState, user_id: &str) -> Result<SessionResponse, ApiError> {
    let mut tx = crate::state::begin_write(&state.db).await?;
    let session = insert_session(&mut tx, state, user_id).await?;
    tx.commit().await?;
    Ok(session)
}

pub(crate) async fn insert_session(tx: &mut sqlx::Transaction<'_, sqlx::Any>, state: &AppState, user_id: &str) -> Result<SessionResponse, ApiError> {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token = hex::encode(raw);
    let now = now_ms();
    let expires_at = now + state.session_ttl_ms.min(state.session_max_ms);
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at, last_used_at, origin_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(new_id())
    .bind(user_id)
    .bind(token_hash(&token))
    .bind(now)
    .bind(expires_at)
    .bind(now)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(SessionResponse { user_id: user_id.to_string(), token, expires_at })
}

/// Swap the caller's token for a fresh one. The new session descends from the same sign-in
/// (`origin_at`), so rotating never extends the absolute lifetime. The push registration made
/// under the old token moves to the new one — a rotation must not cost the device its wakes —
/// and the old token keeps working for [`ROTATE_GRACE_MS`] and then is gone.
///
/// The answer can be lost. A client that sent a **rotation key** ([`ROTATION_KEY_HEADER`]: random,
/// its own, stored before it asked) may therefore ask again with the old token — within the old
/// token's grace, which is never extended, and only while the token issued in its place has not
/// been used. It is then answered **the same token again**: the token issued for a key is derived
/// from the old token and the key with a secret only this host has ([`successor_token`]). So a
/// request that is repeated — the client asking again, or a duplicate of the first request that
/// arrives late, after the client stored the answer — changes nothing and costs nobody their
/// session. Whoever holds only the old token (and not the key) gets nothing from this: it cannot
/// rotate, exactly as before. Without a key (an older app) a rotated token cannot rotate again, as
/// before.
async fn rotate(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Result<Json<SessionResponse>, ApiError> {
    let old = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(ApiError::Unauthorized)?;
    let old_hash = token_hash(old);
    let key: Option<&str> = headers.get(ROTATION_KEY_HEADER).and_then(|v| v.to_str().ok()).filter(|k| (32..=128).contains(&k.len()));
    let key_hash = key.map(token_hash);
    let user_id: String = sqlx::query_scalar("SELECT user_id FROM sessions WHERE token_hash = $1 AND expires_at > $2")
        .bind(&old_hash)
        .bind(now_ms())
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let token = match key {
        Some(key) => successor_token(&rotation_secret(&state).await?, &old_hash, key),
        None => {
            let mut raw = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut raw);
            hex::encode(raw)
        }
    };
    let new_hash = token_hash(&token);
    // One lock order for everything that changes an account's sessions: the account's row first
    // (`lock_account`), then its sessions, then what hangs on them. Under it, what is read below
    // is what is written: a password change, a device removal or reset, a sign-out or another
    // rotation of the same account is wholly before or wholly after this one.
    let mut tx = crate::state::begin_write(&state.db).await?;
    if !lock_account(&mut tx, &user_id).await? {
        return Err(ApiError::Unauthorized);
    }
    // (The time is taken once the lock is held: a grace that ran out while this waited is over.)
    let now = now_ms();
    type RotationRow = (i64, i64, Option<Vec<u8>>, Option<Vec<u8>>);
    let row: Option<RotationRow> = sqlx::query_as("SELECT origin_at, superseded, rotation_key, successor_hash FROM sessions WHERE token_hash = $1 AND expires_at > $2")
        .bind(&old_hash)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
    let (origin_at, superseded, rotation_key, successor) = row.ok_or(ApiError::Unauthorized)?;
    if superseded != 0 {
        // Asked again. Only a live, not-yet-rotated session can be rotated (a stolen old token
        // cannot mint new ones once its owner has rotated) — or one whose answer was lost, by
        // whoever holds the key it was asked with, while what it issued is unused: then that
        // same token is the answer.
        let (Some(presented), Some(stored), Some(successor)) = (&key_hash, &rotation_key, &successor) else { return Err(ApiError::Unauthorized) };
        if !bool::from(subtle::ConstantTimeEq::ct_eq(presented.as_slice(), stored.as_slice())) {
            return Err(ApiError::Unauthorized);
        }
        // (A successor recorded by a build before 52 was random: it cannot be answered again.)
        if !bool::from(subtle::ConstantTimeEq::ct_eq(new_hash.as_slice(), successor.as_slice())) {
            return Err(ApiError::Unauthorized);
        }
        // Counted only now: whoever holds just the old token (no key) must not be able to spend
        // the account's rotations and have the real device's repeat refused.
        state.limiter.check(&format!("rotate:{user_id}"), 30, crate::limiter::HOUR)?;
        let expires_at: Option<i64> = sqlx::query_scalar("SELECT expires_at FROM sessions WHERE token_hash = $1 AND used = 0 AND superseded = 0 AND expires_at > $2")
            .bind(successor)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(expires_at) = expires_at else { return Err(ApiError::Unauthorized) };
        // A registration made under the old token during its grace moves too.
        move_push(&mut tx, &old_hash, successor, now).await?;
        tx.commit().await?;
        return Ok(Json(SessionResponse { user_id, token, expires_at }));
    }
    state.limiter.check(&format!("rotate:{user_id}"), 30, crate::limiter::HOUR)?;
    let expires_at = (now + state.session_ttl_ms).min(origin_at + state.session_max_ms);
    if expires_at <= now {
        return Err(ApiError::Unauthorized);
    }
    // A session issued for "Add a device" belongs to its pairing request until it registered the
    // device: what revokes the request must find it, so it is not rotated before.
    // (device id, device generation, pre-migration, capabilities) of the token being replaced.
    type Claimed = (Option<String>, Option<i64>, i64, Option<String>);
    let claimed: Option<Claimed> = sqlx::query_as(
        "UPDATE sessions SET superseded = 1, expires_at = CASE WHEN expires_at < $1 THEN expires_at ELSE $1 END, rotation_key = $3, successor_hash = $4
          WHERE token_hash = $2 AND superseded = 0 AND expires_at > $5
            AND (device_id IS NOT NULL OR NOT EXISTS (SELECT 1 FROM device_pair_requests WHERE session_hash = $2 AND registered = 0))
          RETURNING device_id, device_generation, pre_migration, capabilities",
    )
    .bind(now + ROTATE_GRACE_MS)
    .bind(&old_hash)
    .bind(&key_hash)
    .bind(&new_hash)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((device_id, device_generation, pre_migration, capabilities)) = claimed else {
        return Err(ApiError::Conflict("this device is still being added"));
    };
    // The new token speaks for the same device as the one it replaces.
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at, last_used_at, origin_at, device_id, device_generation, pre_migration, capabilities)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(new_id())
    .bind(&user_id)
    .bind(&new_hash)
    .bind(now)
    .bind(expires_at)
    .bind(now)
    .bind(origin_at)
    .bind(&device_id)
    .bind(device_generation)
    // A rotated token is the same sign-in: it keeps what the old one could do…
    .bind(pre_migration)
    // …and what its app said it understands (`put_capabilities`).
    .bind(&capabilities)
    .execute(&mut *tx)
    .await?;
    move_push(&mut tx, &old_hash, &new_hash, now).await?;
    tx.commit().await?;
    Ok(Json(SessionResponse { user_id, token, expires_at }))
}

/// The token a rotation with `key` issues in place of the token hashed `old_hash`: the same for
/// the same request, so a repeated one is answered the same (see [`rotate`]). Nobody without
/// this host's [`rotation_secret`] can derive it — not from the old token and the key either.
fn successor_token(secret: &[u8], old_hash: &[u8], key: &str) -> String {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(b"skwod rotation successor v1\0");
    mac.update(old_hash);
    mac.update(key.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// This host's secret for [`successor_token`]: 32 random bytes, made on first use.
async fn rotation_secret(state: &AppState) -> Result<Vec<u8>, ApiError> {
    const READ: &str = "SELECT value FROM instance_secrets WHERE name = 'rotation_secret'";
    if let Some(secret) = sqlx::query_scalar::<_, Vec<u8>>(READ).fetch_optional(&state.db).await? {
        return Ok(secret);
    }
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    sqlx::query("INSERT INTO instance_secrets (name, value, created_at) VALUES ('rotation_secret', $1, $2) ON CONFLICT (name) DO NOTHING")
        .bind(raw.to_vec())
        .bind(now_ms())
        .execute(&state.db)
        .await?;
    Ok(sqlx::query_scalar(READ).fetch_one(&state.db).await?)
}

/// Move what hangs on the session `from` (its push registration, direct push tokens) to `to`.
/// A session has at most one registration: when both have one (the app registered again under
/// the old token during its grace), the one updated last stays.
async fn move_push(tx: &mut sqlx::Transaction<'_, sqlx::Any>, from: &[u8], to: &[u8], now: i64) -> Result<(), ApiError> {
    let older: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT CASE WHEN f.updated_at > t.updated_at THEN t.session_hash ELSE f.session_hash END
           FROM push_registrations f, push_registrations t WHERE f.session_hash = $1 AND t.session_hash = $2",
    )
    .bind(from)
    .bind(to)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(older) = older {
        sqlx::query("DELETE FROM push_registrations WHERE session_hash = $1").bind(older).execute(&mut **tx).await?;
    }
    sqlx::query("UPDATE push_registrations SET session_hash = $1, updated_at = $2 WHERE session_hash = $3").bind(to).bind(now).bind(from).execute(&mut **tx).await?;
    sqlx::query("UPDATE push_tokens SET session_hash = $1 WHERE session_hash = $2").bind(to).bind(from).execute(&mut **tx).await?;
    Ok(())
}

/// Take the account's row lock inside `tx` (a write to its `users` row): every change to an
/// account's sessions — rotation, sign-out, password change, device removal and reset, account
/// deletion — takes it FIRST, so on Postgres they run one after the other per account, always
/// in the same order (account, then sessions, then what hangs on them), and a revocation can
/// never miss a session another transaction is about to commit. (On SQLite every write
/// transaction holds the database's one write lock anyway: `state::begin_write`.) False when the
/// account is gone.
pub(crate) async fn lock_account(tx: &mut sqlx::Transaction<'_, sqlx::Any>, user_id: &str) -> Result<bool, ApiError> {
    Ok(sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1").bind(user_id).execute(&mut **tx).await?.rows_affected() == 1)
}

async fn signup(
    State(state): State<AppState>,
    client: crate::client_key::ClientKey,
    Json(req): Json<SignupRequest>,
) -> Result<Json<SessionResponse>, ApiError> {
    // Per-IP AND per-username windows: the username window stops targeted brute force; the IP
    // window stops password-spraying many usernames from one host (unthrottled with per-name only).
    client.limit_unauthenticated(&state, "signup", 20)?;
    // The name is checked BEFORE it becomes a limiter key (audit M-1): the key used to be the
    // raw field, megabytes of it if the caller liked, kept in memory for the whole window.
    // A bot's name always ends in `_bot` (`bots.rs`); a person cannot take one.
    if !valid_username(&req.username) || req.username.to_lowercase().ends_with(crate::bots::BOT_SUFFIX) {
        return Err(ApiError::BadRequest("username must be 3-32 chars of a-z, 0-9, _"));
    }
    state.limiter.check(&format!("signup:{}", req.username), 10, crate::limiter::MINUTE)?;
    if req.password.len() < 8 {
        return Err(ApiError::BadRequest("password too short (min 8)"));
    }
    if req.password.len() > MAX_PASSWORD {
        return Err(ApiError::BadRequest("password too long"));
    }
    // Join-code gate (ADR-003): required once the instance is initialized, except that with
    // `SKWOD_OPEN_SIGNUP` it stops being required when the owner exists (never before). We track
    // HOW the code validated so a bootstrap (admin_setup_code) signup can claim ownership below.
    let mut is_bootstrap = false;
    let mut invite_code = None;
    if crate::join::signup_requires_code(&state).await? {
        let code = req.join_code.as_deref().ok_or(ApiError::Forbidden)?;
        match crate::join::authorize_join(&state, code).await? {
            crate::join::JoinAuth::Bootstrap => is_bootstrap = true,
            crate::join::JoinAuth::Invite => invite_code = Some(code),
            crate::join::JoinAuth::Invalid => return Err(ApiError::Forbidden),
        }
    } else if let Some(code) = req.join_code.as_deref() {
        // Open signup takes accounts without a code, but the owner's spent setup code is still
        // refused: a leaked one is dead once the owner exists, whatever the host has set.
        if crate::join::is_spent_setup_code(&state, code).await? {
            return Err(ApiError::Forbidden);
        }
    }
    // A name the instance owner banned (`delete_user`, `?ban=1`) is not available again.
    // Answered like a name that is in use — and only AFTER the join code checked out, so
    // nobody without a valid code can probe which names are banned (or taken).
    if instance_banned(&state, "username", req.username.as_bytes()).await? {
        return Err(ApiError::Conflict("username taken"));
    }

    let user_id = new_id();
    let phc = hash_secret_async(req.password.clone()).await?;
    let now = now_ms();

    let mut tx = crate::state::begin_write(&state.db).await?;
    sqlx::query("INSERT INTO users (id, password_hash, created_at, updated_at) VALUES ($1, $2, $3, $4)")
        .bind(&user_id)
        .bind(&phc)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let username_taken = sqlx::query("INSERT INTO profiles (id, username) VALUES ($1, $2)")
        .bind(&user_id)
        .bind(&req.username)
        .execute(&mut *tx)
        .await;
    if let Err(e) = username_taken {
        return Err(map_unique(e, "username taken"));
    }

    // Bootstrap: claim instance ownership ATOMICALLY, inside the signup transaction, so exactly the
    // one signup that wins the `owner_user_id` INSERT is authorized. `authorize_join` reported
    // Bootstrap only from a read of `!owner_claimed()`; two concurrent admin-code signups could both
    // pass that read, so we make bootstrap success conditional on the claim actually inserting. The
    // loser's ON CONFLICT DO NOTHING affects 0 rows → it is rejected and its transaction rolls back,
    // so the admin_setup_code still mints exactly one account even under a race.
    if is_bootstrap {
        let claimed = crate::join::claim_ownership_tx(&mut tx, &user_id).await?;
        if !claimed {
            return Err(ApiError::Forbidden);
        }
    }
    // An invite signup uses the invite up: one of its uses, and one of the few places it has
    // for accounts nobody has admitted yet. In the same transaction as the account, so a code
    // cannot mint more accounts than it allows however the requests race.
    if let Some(code) = invite_code {
        match crate::join::consume_signup_tx(&mut tx, code, &user_id, state.invite_pending_signups, now).await? {
            crate::join::SignupClaim::Claimed => {}
            crate::join::SignupClaim::Invalid => return Err(ApiError::Forbidden),
            crate::join::SignupClaim::Full { invite_id, waiting } => {
                // Nothing of this signup is kept; the people who can free a place are told.
                drop(tx);
                crate::structure::notify_invite_full(&state, &invite_id, waiting).await;
                return Err(ApiError::InviteFull);
            }
        }
    }
    tx.commit().await?;

    Ok(Json(create_session(&state, &user_id).await?))
}

fn map_unique(e: sqlx::Error, msg: &'static str) -> ApiError {
    match ApiError::from(e) {
        ApiError::Conflict(_) => ApiError::Conflict(msg),
        other => other,
    }
}

async fn login(
    State(state): State<AppState>,
    client: crate::client_key::ClientKey,
    Json(req): Json<LoginRequest>,
) -> Result<Json<SessionResponse>, ApiError> {
    // Per-IP AND per-account windows: the account window is the credential-stuffing brake; the IP
    // window stops password-spraying (one password across many usernames from one host).
    client.limit_unauthenticated(&state, "login", 30)?;
    // Only something that can BE a username is looked up or becomes a limiter key (audit
    // M-1). Anything else is "wrong credentials", like an unknown name.
    let username = req.username.to_lowercase();
    if !valid_username(&username) || req.password.len() > MAX_PASSWORD {
        return Err(ApiError::Unauthorized);
    }
    // The per-account brake counts FAILED attempts only (net audit P6): the window used to
    // be spent by every attempt before the password was looked at, so the owner's own
    // sign-ins used it up, and ten requests a minute naming someone kept that person from
    // signing in whatever they typed. A full window still refuses before any verification —
    // it is what protects the password, and no number of callers gets around it.
    // The attempt is TAKEN here, before anything is verified, and given back only when the
    // password turns out right — so a parallel burst cannot all get in ahead of the count.
    let failures = format!("login:{username}");
    state.limiter.take(&failures, LOGIN_FAILURES_PER_MINUTE, crate::limiter::MINUTE)?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT u.id, u.password_hash FROM users u JOIN profiles p ON p.id = u.id WHERE p.username = $1 AND u.kind = 'user'")
            .bind(&username)
            .fetch_optional(&state.db)
            .await?;
    // Verify against a real or dummy hash either way, so response timing doesn't
    // reveal whether the username exists.
    const DUMMY_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (user_id, phc) = match &row {
        Some((id, phc)) => (Some(id.as_str()), phc.as_str()),
        None => (None, DUMMY_PHC),
    };
    // No slot (the host is busy): the attempt was never judged, so it is given back.
    let verified = match verify_secret_async(req.password.clone(), phc.to_string()).await {
        Ok(verified) => verified,
        Err(e) => {
            state.limiter.refund(&failures);
            return Err(e);
        }
    };
    let Some(user_id) = user_id.filter(|_| verified) else { return Err(ApiError::Unauthorized) };
    state.limiter.refund(&failures);
    // The session is made under the account lock, and only while the password is still the one
    // just verified: a password change that committed meanwhile ended every other session, and
    // one made with the old password must not be issued after it.
    let mut tx = crate::state::begin_write(&state.db).await?;
    if !lock_account(&mut tx, user_id).await? {
        return Err(ApiError::Unauthorized);
    }
    let current: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1").bind(user_id).fetch_optional(&mut *tx).await?;
    if current.as_deref() != Some(phc) {
        return Err(ApiError::Unauthorized);
    }
    let session = insert_session(&mut tx, &state, user_id).await?;
    tx.commit().await?;
    Ok(Json(session))
}

async fn logout(State(state): State<AppState>, parts: axum::http::HeaderMap) -> Result<(), ApiError> {
    let token = parts
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(ApiError::Unauthorized)?;
    let hash = token_hash(token);
    let key_hash = presented_rotation_key(&parts);
    let Some(user_id) = sqlx::query_scalar::<_, String>("SELECT user_id FROM sessions WHERE token_hash = $1").bind(&hash).fetch_optional(&state.db).await? else {
        return Ok(());
    };
    let mut tx = crate::state::begin_write(&state.db).await?;
    lock_account(&mut tx, &user_id).await?;
    for gone in sign_in_line(&mut tx, &hash, key_hash.as_deref(), now_ms()).await? {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1").bind(gone).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// What a sign-out with the session `hash` ends. Always the session itself. Beyond it only while
/// it is still valid (an expired or leaked old token ends nothing but itself):
///
/// - the tokens it replaced that are still in their grace (the holder of the new token signs
///   out the whole sign-in);
/// - when it was rotated and is in its grace: the token issued in its place while nobody has
///   used it (the answer may still be outstanding) — and only for a request that presents the
///   rotation key it was rotated with, as a repeated rotation would. Holding the old token alone
///   is not enough to end the session somebody else is about to use; a used successor is
///   somebody's session and is never ended from here.
async fn sign_in_line(tx: &mut sqlx::Transaction<'_, sqlx::Any>, hash: &[u8], key_hash: Option<&[u8]>, now: i64) -> Result<Vec<Vec<u8>>, ApiError> {
    let mut line = vec![hash.to_vec()];
    let row: Option<(i64, Option<Vec<u8>>)> = sqlx::query_as("SELECT superseded, rotation_key FROM sessions WHERE token_hash = $1 AND expires_at > $2")
        .bind(hash)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await?;
    let Some((superseded, rotation_key)) = row else { return Ok(line) };
    let key_matches = matches!((key_hash, &rotation_key), (Some(p), Some(k)) if bool::from(subtle::ConstantTimeEq::ct_eq(p, k.as_slice())));
    if superseded != 0 && key_matches {
        let successor: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT s.token_hash FROM sessions o JOIN sessions s ON s.token_hash = o.successor_hash
              WHERE o.token_hash = $1 AND o.superseded = 1 AND o.expires_at > $2 AND s.used = 0 AND s.superseded = 0 AND s.expires_at > $2",
        )
        .bind(hash)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await?;
        line.extend(successor);
    }
    // Predecessors: a grace is minutes long, so the chain is short; bounded all the same.
    let mut current = hash.to_vec();
    for _ in 0..8 {
        let before: Option<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM sessions WHERE successor_hash = $1 AND superseded = 1").bind(&current).fetch_optional(&mut **tx).await?;
        let Some(before) = before else { break };
        if line.contains(&before) { break }
        line.push(before.clone());
        current = before;
    }
    Ok(line)
}

#[derive(Deserialize)]
pub struct ChangePassword {
    pub old_password: String,
    pub new_password: String,
}

/// Change the account password. Needs the OLD password and — once the account has a device —
/// a proof signed by one of its devices over the new password: a stolen session token alone
/// cannot lock the owner out, and neither can someone who only knows the old password.
/// Every OTHER session of the account ends (and its push registration with it); the calling
/// session carries on ([`end_other_sessions`]).
async fn change_password(
    State(state): State<AppState>,
    auth: AuthUser,
    headers: axum::http::HeaderMap,
    Json(req): Json<ChangePassword>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.limiter.check(&format!("password:{}", auth.user_id), 10, crate::limiter::HOUR)?;
    if req.new_password.len() < 8 {
        return Err(ApiError::BadRequest("password too short (min 8)"));
    }
    if req.new_password.len() > MAX_PASSWORD {
        return Err(ApiError::BadRequest("password too long"));
    }
    let phc: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1").bind(&auth.user_id).fetch_one(&state.db).await?;
    if !verify_secret_async(req.old_password.clone(), phc.clone()).await? {
        return Err(ApiError::Forbidden);
    }
    let devices: i64 = sqlx::query_scalar("SELECT count(*) FROM user_devices WHERE user_id = $1").bind(&auth.user_id).fetch_one(&state.db).await?;
    if devices > 0 {
        // Proof by a device AND this session being that device's current install.
        crate::keydir::device_authority(&state, &auth, &headers, "password", "", req.new_password.as_bytes()).await?;
    }
    let new_phc = hash_secret_async(req.new_password.clone()).await?;
    let mut tx = crate::state::begin_write(&state.db).await?;
    if !lock_account(&mut tx, &auth.user_id).await? {
        return Err(ApiError::Unauthorized);
    }
    sqlx::query("UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3")
        .bind(&new_phc)
        .bind(now_ms())
        .bind(&auth.user_id)
        .execute(&mut *tx)
        .await?;
    let revoked = end_other_sessions(&mut tx, &auth.user_id, &auth.session_hash, presented_rotation_key(&headers).as_deref()).await?;
    tx.commit().await?;
    // Open sockets of the ended sessions notice at their next session re-check (ws.rs).
    state.rt.publish(&crate::rt::user_topic(&auth.user_id), "sessions_revoked", serde_json::json!({}));
    Ok(Json(serde_json::json!({ "success": true, "revoked_sessions": revoked })))
}

/// End every session of `user_id` but the caller's own, with their push registrations; returns
/// how many ended. Inside the caller's transaction, after [`lock_account`].
///
/// One more is kept: when the caller's token was rotated away and is in its grace, the token
/// issued in its place — only if the request presents the rotation key it was rotated with
/// (`key_hash`, compared in constant time, as a repeated rotation does), and only while that
/// token is unused, not rotated itself and not expired. That is an app whose rotation answer was
/// lost: it still uses the old token and gets the new one by asking again (`rotate`); ending it as
/// "another session" signed the app out when the grace ran out. Without the key nothing beyond
/// the caller is kept: a thief who rotated a stolen token holds exactly such a successor, and the
/// owner's "sign out everywhere else" must end it. One hop, never a chain.
pub(crate) async fn end_other_sessions(tx: &mut sqlx::Transaction<'_, sqlx::Any>, user_id: &str, caller: &[u8], key_hash: Option<&[u8]>) -> Result<u64, ApiError> {
    let now = now_ms();
    let mut keep = vec![caller.to_vec()];
    if let Some(presented) = key_hash {
        let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT o.rotation_key, s.token_hash FROM sessions o JOIN sessions s ON s.token_hash = o.successor_hash
              WHERE o.token_hash = $1 AND o.user_id = $2 AND o.superseded = 1 AND o.expires_at > $3 AND o.rotation_key IS NOT NULL
                AND s.used = 0 AND s.superseded = 0 AND s.expires_at > $3",
        )
        .bind(caller)
        .bind(user_id)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some((stored, successor)) = row {
            if bool::from(subtle::ConstantTimeEq::ct_eq(presented, stored.as_slice())) {
                keep.push(successor);
            }
        }
    }
    let placeholders: Vec<String> = (0..keep.len()).map(|i| format!("${}", i + 2)).collect();
    let not_kept = placeholders.join(", ");
    let regs = format!("DELETE FROM push_registrations WHERE user_id = $1 AND session_hash NOT IN ({not_kept})");
    let mut q = sqlx::query(&regs).bind(user_id);
    for k in &keep {
        q = q.bind(k.clone());
    }
    q.execute(&mut **tx).await?;
    let sessions = format!("DELETE FROM sessions WHERE user_id = $1 AND token_hash NOT IN ({not_kept})");
    let mut q = sqlx::query(&sessions).bind(user_id);
    for k in &keep {
        q = q.bind(k.clone());
    }
    Ok(q.execute(&mut **tx).await?.rows_affected())
}

/// The hash of the rotation key a request presents ([`ROTATION_KEY_HEADER`]), if it has one.
pub(crate) fn presented_rotation_key(headers: &axum::http::HeaderMap) -> Option<Vec<u8>> {
    headers.get(ROTATION_KEY_HEADER).and_then(|v| v.to_str().ok()).filter(|k| (32..=128).contains(&k.len())).map(token_hash)
}

#[derive(Serialize)]
struct MeResponse {
    user_id: String,
    username: String,
}

async fn me(State(state): State<AppState>, auth: AuthUser) -> Result<Json<MeResponse>, ApiError> {
    let username: String = sqlx::query_scalar(
        "SELECT p.username FROM profiles p WHERE p.id = $1",
    )
    .bind(&auth.user_id)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(MeResponse { user_id: auth.user_id, username }))
}
