//! A skwod's custom stickers (0.57).
//!
//! A sticker is a small picture a skwod keeps for everyone in it to send. Each one is sealed by
//! a member's app under the skwod's space key (the key that already protects its name), bound to
//! the skwod AND to the sticker's id inside the ciphertext. The host stores the ciphertext and
//! never sees the picture, its name, or who added it: the table has an id, the skwod, the bytes
//! and a time, nothing else.
//!
//! What the host decides: who may add or remove one (the owner and members with Manage Server
//! or Administrator, as for the skwod's name), how large one may be, and how many a skwod keeps.
//! What it could still do, being the one who stores them: withhold a sticker, or serve one again
//! after it was removed. It cannot alter one, read one, or move one to another skwod or id.
//!
//! SENDING a sticker does not come here: the app sends the picture as an ordinary end-to-end
//! encrypted attachment, so recipients on any app version see a picture.
//!
//! - `GET    /api/servers/:id/stickers`: ids and times (members);
//! - `GET    /api/servers/:id/stickers/:sticker_id`: one sealed record (members);
//! - `PUT    /api/servers/:id/stickers/:sticker_id` `{ sticker_ciphertext }`: add (Manage Server);
//! - `DELETE /api/servers/:id/stickers/:sticker_id`: remove (Manage Server).

use axum::extract::{Path, State};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::perms;
use crate::state::{now_ms, AppState};

/// Largest sticker picture the core seals (bytes); sealing and the name add well under 2 KiB.
pub const MAX_STICKER_IMAGE: usize = 512 * 1024;
/// Largest sealed sticker record (decoded bytes).
pub const MAX_STICKER_CIPHERTEXT: usize = MAX_STICKER_IMAGE + 2 * 1024;
/// Body limit of the `PUT`: base64 of the largest record, plus the JSON around it.
pub const STICKER_BODY_LIMIT: usize = MAX_STICKER_CIPHERTEXT / 3 * 4 + 4 * 1024;
/// Stickers one skwod keeps.
pub const MAX_STICKERS: i64 = 60;
/// Stickers one account may add per hour (over all skwods).
const ADDS_PER_HOUR: u32 = 60;

pub fn routes() -> Router<AppState> {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::get;
    Router::new()
        .route("/servers/:server_id/stickers", get(list))
        .route("/servers/:server_id/stickers/:sticker_id", get(one).put(add).delete(remove))
        .layer(DefaultBodyLimit::max(STICKER_BODY_LIMIT))
}

/// A sticker id as an app chooses it: a lowercase hyphenated UUID, nothing else. It is bound
/// into the ciphertext, so the app picks it before sealing.
fn valid_sticker_id(id: &str) -> bool {
    id.len() == 36 && uuid::Uuid::try_parse(id).is_ok_and(|u| u.hyphenated().to_string() == id)
}

async fn require_member(state: &AppState, server_id: &str, user_id: &str) -> Result<(), ApiError> {
    if !crate::structure::is_server_member(state, server_id, user_id).await? {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

/// Which stickers a skwod has: ids and when each was added, oldest first. Members only. An app
/// fetches the records it does not hold yet and drops the ones no longer listed.
async fn list(State(state): State<AppState>, auth: AuthUser, Path(server_id): Path<String>) -> Result<Json<Value>, ApiError> {
    require_member(&state, &server_id, &auth.user_id).await?;
    let rows: Vec<(String, i64)> = sqlx::query_as("SELECT id, created_at FROM server_stickers WHERE server_id = $1 ORDER BY created_at, id")
        .bind(&server_id)
        .fetch_all(&state.db)
        .await?;
    let stickers: Vec<Value> = rows.into_iter().map(|(id, at)| json!({ "id": id, "created_at": at })).collect();
    Ok(Json(json!({ "server_id": server_id, "stickers": stickers, "max_stickers": MAX_STICKERS, "max_image_bytes": MAX_STICKER_IMAGE })))
}

/// One sealed sticker record. Members only.
async fn one(State(state): State<AppState>, auth: AuthUser, Path((server_id, sticker_id)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    require_member(&state, &server_id, &auth.user_id).await?;
    let row: Option<(Vec<u8>, i64)> = sqlx::query_as("SELECT sticker_ciphertext, created_at FROM server_stickers WHERE server_id = $1 AND id = $2")
        .bind(&server_id)
        .bind(&sticker_id)
        .fetch_optional(&state.db)
        .await?;
    let (sealed, at) = row.ok_or(ApiError::NotFound)?;
    Ok(Json(json!({ "id": sticker_id, "sticker_ciphertext": B64.encode(sealed), "created_at": at })))
}

#[derive(Deserialize)]
struct AddSticker {
    /// base64 of the sealed record, as the core seals it.
    sticker_ciphertext: String,
}

/// Add a sticker. Manage Server (or Administrator, or the owner). A sticker is never replaced:
/// an id that exists is refused, so what members already hold under an id stays what it was.
async fn add(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((server_id, sticker_id)): Path<(String, String)>,
    Json(req): Json<AddSticker>,
) -> Result<Json<Value>, ApiError> {
    crate::structure::require_permission(&state, &server_id, &auth.user_id, perms::MANAGE_SERVER).await?;
    if !valid_sticker_id(&sticker_id) {
        return Err(ApiError::BadRequest("a sticker id is a lowercase UUID"));
    }
    let sealed = B64.decode(req.sticker_ciphertext.as_bytes()).map_err(|_| ApiError::BadRequest("invalid base64"))?;
    if sealed.is_empty() {
        return Err(ApiError::BadRequest("sticker_ciphertext is empty"));
    }
    if sealed.len() > MAX_STICKER_CIPHERTEXT {
        return Err(ApiError::PayloadTooLarge("that sticker is too large (512 KB at most)"));
    }
    state.limiter.check(&format!("sticker_add:{}", auth.user_id), ADDS_PER_HOUR, crate::limiter::HOUR)?;
    // Like attachments: nothing new is stored while the host's disk is below its reserve.
    if crate::blobs::free_space(&state.blob_dir).is_some_and(|free| free < state.blob_free_floor_bytes) {
        return Err(ApiError::InsufficientStorage("the host's disk is nearly full, so it isn't accepting stickers right now"));
    }
    let mut tx = crate::state::begin_write(&state.db).await?;
    // The skwod's row lock FIRST (a write to its `servers` row, as `auth::lock_account` does for
    // an account): on Postgres two additions to one skwod then run one after the other, so the
    // count below is the count the insert is made under and the cap holds however many arrive at
    // once. (On SQLite the write transaction alone serializes: `state::begin_write`.)
    if sqlx::query("UPDATE servers SET updated_at = updated_at WHERE id = $1").bind(&server_id).execute(&mut *tx).await?.rows_affected() != 1 {
        return Err(ApiError::NotFound);
    }
    let count: i64 = sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM server_stickers WHERE server_id = $1").bind(&server_id).fetch_one(&mut *tx).await?;
    if count >= MAX_STICKERS {
        return Err(ApiError::Conflict("this skwod has as many stickers as it can keep (60); remove one first"));
    }
    let at = now_ms();
    sqlx::query("INSERT INTO server_stickers (id, server_id, sticker_ciphertext, created_at) VALUES ($1, $2, $3, $4)")
        .bind(&sticker_id)
        .bind(&server_id)
        .bind(sealed)
        .bind(at)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "id": sticker_id, "created_at": at })))
}

/// Remove a sticker. Manage Server (or Administrator, or the owner). Pictures already sent with
/// it are messages of their own and stay.
async fn remove(State(state): State<AppState>, auth: AuthUser, Path((server_id, sticker_id)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    crate::structure::require_permission(&state, &server_id, &auth.user_id, perms::MANAGE_SERVER).await?;
    let gone = sqlx::query("DELETE FROM server_stickers WHERE server_id = $1 AND id = $2").bind(&server_id).bind(&sticker_id).execute(&state.db).await?;
    if gone.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(Json(json!({ "removed": sticker_id })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{send, share_server, signup, test_state};
    use axum::http::StatusCode;

    fn id(n: u8) -> String {
        format!("00000000-0000-4000-8000-0000000000{n:02x}")
    }

    fn sealed(bytes: &[u8]) -> Value {
        json!({ "sticker_ciphertext": B64.encode(bytes) })
    }

    #[tokio::test]
    async fn owners_and_managers_add_and_remove_members_read_and_strangers_get_nothing() {
        let state = test_state().await;
        let app = crate::api::router(state.clone());
        let (alice_id, alice) = signup(&app, "alice").await;
        let (bob_id, bob) = signup(&app, "bobby").await;
        let (_, eve) = signup(&app, "evelyn").await;
        let server = share_server(&state.db, &[&alice_id, &bob_id]).await;
        let path = |n: u8| format!("/api/servers/{server}/stickers/{}", id(n));
        let list_path = format!("/api/servers/{server}/stickers");

        // A plain member cannot add; a stranger cannot even look; signed out is signed out.
        assert_eq!(send(&app, "PUT", &path(1), Some(&bob), Some(sealed(b"ciphertext-1"))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&app, "PUT", &path(1), Some(&eve), Some(sealed(b"ciphertext-1"))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&app, "GET", &list_path, Some(&eve), None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&app, "GET", &list_path, None, None).await.0, StatusCode::UNAUTHORIZED);

        // The owner adds one; every member reads exactly the bytes that were stored.
        let (st, body) = send(&app, "PUT", &path(1), Some(&alice), Some(sealed(b"ciphertext-1"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let (st, listed) = send(&app, "GET", &list_path, Some(&bob), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(listed["stickers"].as_array().unwrap().len(), 1);
        assert_eq!(listed["stickers"][0]["id"], id(1));
        let (st, got) = send(&app, "GET", &path(1), Some(&bob), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got["sticker_ciphertext"], B64.encode(b"ciphertext-1"));
        assert_eq!(send(&app, "GET", &path(1), Some(&eve), None).await.0, StatusCode::FORBIDDEN);

        // Never replaced: the same id again is refused and the stored bytes stay.
        assert_eq!(send(&app, "PUT", &path(1), Some(&alice), Some(sealed(b"something-else"))).await.0, StatusCode::CONFLICT);
        assert_eq!(send(&app, "GET", &path(1), Some(&bob), None).await.1["sticker_ciphertext"], B64.encode(b"ciphertext-1"));

        // The table holds ciphertext and no word about who added it.
        let columns: Vec<String> = if crate::state::is_sqlite(&state.db) {
            sqlx::query_scalar("SELECT name FROM pragma_table_info('server_stickers') ORDER BY name").fetch_all(&state.db).await.unwrap()
        } else {
            sqlx::query_scalar("SELECT column_name::text FROM information_schema.columns WHERE table_name = 'server_stickers' ORDER BY column_name").fetch_all(&state.db).await.unwrap()
        };
        assert_eq!(columns, ["created_at", "id", "server_id", "sticker_ciphertext"]);

        // A member with Manage Server (not the owner) may add and remove too.
        let role = crate::state::new_id();
        sqlx::query(&crate::tests::pg("INSERT INTO roles (id, server_id, name_ciphertext, permissions, position) VALUES ($1, $2, x'00', $3, 1)")).bind(&role).bind(&server).bind(perms::MANAGE_SERVER).execute(&state.db).await.unwrap();
        let member: String = sqlx::query_scalar("SELECT id FROM server_members WHERE server_id = $1 AND user_id = $2").bind(&server).bind(&bob_id).fetch_one(&state.db).await.unwrap();
        sqlx::query("INSERT INTO member_roles (id, server_member_id, role_id) VALUES ($1, $2, $3)").bind(crate::state::new_id()).bind(&member).bind(&role).execute(&state.db).await.unwrap();
        assert_eq!(send(&app, "PUT", &path(2), Some(&bob), Some(sealed(b"ciphertext-2"))).await.0, StatusCode::OK);
        assert_eq!(send(&app, "DELETE", &path(1), Some(&bob), None).await.0, StatusCode::OK);
        assert_eq!(send(&app, "DELETE", &path(1), Some(&bob), None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(send(&app, "DELETE", &path(2), Some(&eve), None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&app, "GET", &path(1), Some(&alice), None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(send(&app, "GET", &list_path, Some(&alice), None).await.1["stickers"].as_array().unwrap().len(), 1);

        // Another skwod's member cannot reach this skwod's sticker through their own skwod's path.
        let other = share_server(&state.db, &[&alice_id]).await;
        assert_eq!(send(&app, "GET", &format!("/api/servers/{other}/stickers/{}", id(2)), Some(&alice), None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(send(&app, "DELETE", &format!("/api/servers/{other}/stickers/{}", id(2)), Some(&alice), None).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn size_count_and_id_shape_are_bounded() {
        let state = test_state().await;
        let app = crate::api::router(state.clone());
        let (alice_id, alice) = signup(&app, "alice").await;
        let server = share_server(&state.db, &[&alice_id]).await;
        let path = |sticker: &str| format!("/api/servers/{server}/stickers/{sticker}");

        for bad in ["nope", "00000000-0000-4000-8000-00000000000G", "00000000-0000-4000-8000-0000000000AA", "00000000000040008000000000000001"] {
            assert_eq!(send(&app, "PUT", &path(bad), Some(&alice), Some(sealed(b"x"))).await.0, StatusCode::BAD_REQUEST, "{bad}");
        }
        assert_eq!(send(&app, "PUT", &path(&id(1)), Some(&alice), Some(json!({ "sticker_ciphertext": "not base64!" }))).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(send(&app, "PUT", &path(&id(1)), Some(&alice), Some(sealed(b""))).await.0, StatusCode::BAD_REQUEST);
        // Exactly the cap is stored; one byte more is refused.
        assert_eq!(send(&app, "PUT", &path(&id(1)), Some(&alice), Some(sealed(&vec![7u8; MAX_STICKER_CIPHERTEXT]))).await.0, StatusCode::OK);
        assert_eq!(send(&app, "PUT", &path(&id(2)), Some(&alice), Some(sealed(&vec![7u8; MAX_STICKER_CIPHERTEXT + 1]))).await.0, StatusCode::PAYLOAD_TOO_LARGE);

        // A skwod keeps 60. (Filled in the table: the hourly allowance is 60 adds too.)
        for n in 2..=MAX_STICKERS as u8 {
            sqlx::query(&crate::tests::pg("INSERT INTO server_stickers (id, server_id, sticker_ciphertext, created_at) VALUES ($1, $2, x'00', $3)"))
                .bind(id(n))
                .bind(&server)
                .bind(n as i64)
                .execute(&state.db)
                .await
                .unwrap();
        }
        assert_eq!(send(&app, "PUT", &path(&id(200)), Some(&alice), Some(sealed(b"x"))).await.0, StatusCode::CONFLICT);
        assert_eq!(send(&app, "DELETE", &path(&id(2)), Some(&alice), None).await.0, StatusCode::OK);
        assert_eq!(send(&app, "PUT", &path(&id(200)), Some(&alice), Some(sealed(b"x"))).await.0, StatusCode::OK);

        // Nothing new while the disk is below the host's reserve.
        let mut full = state.clone();
        full.blob_free_floor_bytes = u64::MAX;
        let full_app = crate::api::router(full);
        assert_eq!(send(&full_app, "DELETE", &path(&id(3)), Some(&alice), None).await.0, StatusCode::OK);
        assert_eq!(send(&full_app, "PUT", &path(&id(201)), Some(&alice), Some(sealed(b"x"))).await.0, StatusCode::INSUFFICIENT_STORAGE);
    }

    /// Many additions to one skwod at the same moment: exactly as many as there is room for
    /// are stored, on SQLite and (under `SKWOD_TEST_POSTGRES`, the server-postgres CI job) on
    /// Postgres, where a count taken without the skwod's row lock would let them all through.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_additions_never_exceed_the_cap() {
        let state = crate::tests::test_state_concurrent().await;
        let app = crate::api::router(state.clone());
        let (alice_id, alice) = signup(&app, "alice").await;
        let server = share_server(&state.db, &[&alice_id]).await;
        // Two places left.
        for n in 0..(MAX_STICKERS - 2) as u8 {
            sqlx::query(&crate::tests::pg("INSERT INTO server_stickers (id, server_id, sticker_ciphertext, created_at) VALUES ($1, $2, x'00', $3)"))
                .bind(id(n))
                .bind(&server)
                .bind(n as i64)
                .execute(&state.db)
                .await
                .unwrap();
        }
        let racers = 12u8;
        let gate = std::sync::Arc::new(tokio::sync::Barrier::new(racers as usize));
        let tasks: Vec<_> = (0..racers)
            .map(|n| {
                let (app, gate, alice) = (app.clone(), gate.clone(), alice.clone());
                let path = format!("/api/servers/{server}/stickers/{}", id(100 + n));
                tokio::spawn(async move {
                    gate.wait().await;
                    send(&app, "PUT", &path, Some(&alice), Some(sealed(b"raced"))).await.0
                })
            })
            .collect();
        let mut statuses = Vec::new();
        for t in tasks {
            statuses.push(t.await.unwrap());
        }
        let stored = statuses.iter().filter(|s| **s == StatusCode::OK).count();
        assert_eq!(stored, 2, "{statuses:?}");
        assert!(statuses.iter().all(|s| *s == StatusCode::OK || *s == StatusCode::CONFLICT), "{statuses:?}");
        let count: i64 = sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM server_stickers WHERE server_id = $1").bind(&server).fetch_one(&state.db).await.unwrap();
        assert_eq!(count, MAX_STICKERS);
    }

    #[tokio::test]
    async fn deleting_the_skwod_takes_its_stickers_with_it() {
        let state = test_state().await;
        let app = crate::api::router(state.clone());
        let (alice_id, alice) = signup(&app, "alice").await;
        let server = share_server(&state.db, &[&alice_id]).await;
        assert_eq!(send(&app, "PUT", &format!("/api/servers/{server}/stickers/{}", id(1)), Some(&alice), Some(sealed(b"x"))).await.0, StatusCode::OK);
        sqlx::query("DELETE FROM servers WHERE id = $1").bind(&server).execute(&state.db).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT CAST(count(*) AS BIGINT) FROM server_stickers").fetch_one(&state.db).await.unwrap();
        assert_eq!(left, 0);
    }
}
