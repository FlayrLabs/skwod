//! Direct-message calls (0.57): a 1:1 or group conversation (up to 10 people) calls through the
//! same call service as the voice rooms (docs/CALLS-1TO1-AND-SCREENSHARE.md).
//!
//! - `POST /api/dms/:id/voice-token`: a LiveKit token for room `skwod-dm-<conversation id>`, for
//!   a current participant of a conversation of 2 to 10 people. A 1:1 conversation also needs no
//!   block either way and the "who may reach whom" relationship (`keydir::knows`), the same rules
//!   a direct message obeys. Fail closed: no call service, no token (ADR-007).
//! - `POST`/`DELETE /api/dms/:id/ring`, `POST /api/dms/:id/ring/decline`, `GET /api/dm-rings`:
//!   ringing, held in memory for [`crate::voice::RING_TTL_MS`] and never written anywhere.
//!
//! **Older apps are never reached by a DM ring.** An iPhone woken by a VoIP push must report a
//! call to the system, and an older app has no screen for a DM ring. So a DM ring goes only to
//! sessions that declared [`CAP_DM_CALLS`] (`PUT /api/auth/capabilities`) on every path: the
//! `dm_ring` / `dm_ring_cancel` / `dm_ring_declined` / `dm_voice_state` realtime events
//! (`RtEvent::gate_capability`, checked per socket before delivery), the ring list, and the call
//! wake through the push gateway ([`wake_capable`]). Room rings (`voice.rs`) are a separate store
//! and a separate event name: nothing here is ever served as a room ring.
//!
//! **What the host learns:** who called whom, when, for how long and who joined (the token
//! requests, the rings and the room's participants as the SFU lists them), and whether camera or
//! screen was on. Never media or media keys: each device's frame key travels sealed
//! (`Content::DmVoiceKey`) to the conversation's members as that device holds them.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::auth::{session_has, AuthUser, CAP_DM_CALLS};
use crate::error::ApiError;
use crate::rt::user_topic;
use crate::state::{now_ms, AppState};
use crate::voice::RING_TTL_MS;

/// LiveKit room name = this prefix + the conversation id. It also starts with the voice rooms'
/// `skwod-` prefix, so every reader of room names tests this one FIRST.
pub(crate) const DM_ROOM_PREFIX: &str = "skwod-dm-";
/// The most people a direct-message call can have (the apps allow 10 in a group).
pub(crate) const MAX_CALL_PEOPLE: usize = 10;

pub fn routes() -> Router<AppState> {
    use axum::routing::{get, post};
    Router::new()
        .route("/dms/:conversation_id/voice-token", post(dm_voice_token))
        .route("/dms/:conversation_id/ring", post(ring).delete(cancel_ring))
        .route("/dms/:conversation_id/ring/decline", post(decline_ring))
        .route("/dm-rings", get(list_rings))
}

/// Everyone in `conversation_id` right now. A database error is an error, never "nobody".
async fn participants(state: &AppState, conversation_id: &str) -> Result<Vec<String>, ApiError> {
    Ok(sqlx::query_scalar("SELECT user_id FROM dm_participants WHERE conversation_id = $1 ORDER BY user_id")
        .bind(conversation_id)
        .fetch_all(&state.db)
        .await?)
}

/// Whether `user_id` may be in `conversation_id`'s call right now: a participant of a
/// conversation of 2 to 10 people and, in a 1:1, no block either way and still someone the
/// other side may reach. `Ok(false)` is a definite no; `Err` is "could not tell" (the reconciler
/// must not throw people out of a live call over a database error).
pub(crate) async fn standing(state: &AppState, conversation_id: &str, user_id: &str) -> Result<bool, ApiError> {
    let people = participants(state, conversation_id).await?;
    if !people.iter().any(|p| p == user_id) || people.len() < 2 || people.len() > MAX_CALL_PEOPLE {
        return Ok(false);
    }
    if let Some(peer) = crate::messages::dm_peer(state, conversation_id, user_id).await? {
        if crate::safety::pair_blocked(state, user_id, &peer).await? || !crate::keydir::knows(state, user_id, &peer).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The conversation's participants, when the caller may call in it ([`standing`]); otherwise the
/// refusal a message to it would get.
async fn callable(state: &AppState, conversation_id: &str, user_id: &str) -> Result<Vec<String>, ApiError> {
    crate::messages::require_dm_participant(state, conversation_id, user_id).await?;
    let people = participants(state, conversation_id).await?;
    if people.len() < 2 {
        return Err(ApiError::BadRequest("there is nobody to call in this conversation"));
    }
    if people.len() > MAX_CALL_PEOPLE {
        return Err(ApiError::BadRequest("calls are for conversations of up to 10 people"));
    }
    if !standing(state, conversation_id, user_id).await? {
        return Err(ApiError::Forbidden);
    }
    Ok(people)
}

async fn dm_voice_token(
    State(state): State<AppState>,
    auth: AuthUser,
    p2p_peer: Option<axum::Extension<crate::client_key::P2pPeer>>,
    Path(conversation_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    callable(&state, &conversation_id, &auth.user_id).await?;
    let (Some((api_key, api_secret)), Some(url)) = (crate::voice::livekit_creds(&state).await?, crate::voice::livekit_url(&state).await?) else {
        let status = crate::livekit::status(&state).await;
        return Err(ApiError::VoiceOff { starting: status.phase == crate::livekit::VoicePhase::Starting, reason: status.reason.code() });
    };
    let room = format!("{DM_ROOM_PREFIX}{conversation_id}");
    let now_secs = now_ms() / 1000;
    // Everyone in a direct-message call may speak, and so may share a screen.
    let token = crate::voice::sign_jwt_with(&api_key, &api_secret, &room, &auth.user_id, now_secs, true, false);
    state.voice_states.token_minted(now_ms());
    let tunnel = p2p_peer.is_some() && crate::p2p::livekit_target(&state).await.is_some();
    // Joining answers a ring: stop it on this account's other devices.
    if let Some(ring_id) = state.dm_rings.answered(&conversation_id, &auth.user_id) {
        state.rt.publish(&user_topic(&auth.user_id), "dm_ring_cancel", json!({ "conversation_id": conversation_id, "ring_id": ring_id, "reason": "answered" }));
    }
    Ok(Json(json!({
        "token": token, "room": room, "url": url, "tunnel": tunnel,
        "expires_at": (now_secs + crate::voice::TOKEN_TTL_SECS) * 1000,
    })))
}

/// One ringing direct-message call. Memory only.
#[derive(Clone, Debug)]
pub struct DmRing {
    pub ring_id: String,
    pub from: String,
    pub is_group: bool,
    /// People still being rung (an answer, a decline or the caller's cancel removes them).
    pub targets: HashSet<String>,
    pub expires_at: i64,
}

impl DmRing {
    fn payload(&self, conversation_id: &str, replay: bool) -> Value {
        json!({
            "conversation_id": conversation_id, "from": self.from, "ring_id": self.ring_id,
            "is_group": self.is_group, "expires_at": self.expires_at, "replay": replay,
        })
    }
}

/// The ringing DM call per conversation (at most one each; expired ones swept on insert). Kept
/// apart from the voice rooms' `Rings` on purpose: every reader of that store serves room rings
/// to any app.
#[derive(Clone, Default)]
pub struct DmRings(Arc<Mutex<HashMap<String, DmRing>>>);

impl DmRings {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, DmRing>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Start ringing; returns a live ring of the conversation this one replaced (someone else
    /// rang it first, or both sides rang at once), whose targets must be told it is over.
    fn start(&self, conversation_id: &str, ring: DmRing, now: i64) -> Option<DmRing> {
        let mut map = self.lock();
        map.retain(|_, r| r.expires_at > now);
        map.insert(conversation_id.to_string(), ring)
    }

    /// Live rings that target `user_id`, as `(conversation id, ring)`.
    pub(crate) fn for_user(&self, user_id: &str, now: i64) -> Vec<(String, DmRing)> {
        self.lock().iter().filter(|(_, r)| r.expires_at > now && r.targets.contains(user_id)).map(|(c, r)| (c.clone(), r.clone())).collect()
    }

    /// Stop ringing `user_id` (they joined or declined). The ring id if they were being rung.
    fn stop_for(&self, conversation_id: &str, user_id: &str) -> Option<DmRing> {
        let mut map = self.lock();
        let ring = map.get_mut(conversation_id)?;
        if !ring.targets.remove(user_id) {
            return None;
        }
        let out = ring.clone();
        if ring.targets.is_empty() {
            map.remove(conversation_id);
        }
        Some(out)
    }

    fn answered(&self, conversation_id: &str, user_id: &str) -> Option<String> {
        self.stop_for(conversation_id, user_id).map(|r| r.ring_id)
    }

    /// The caller gave up: the ring, if `from` started it.
    fn cancel(&self, conversation_id: &str, from: &str) -> Option<DmRing> {
        let mut map = self.lock();
        if map.get(conversation_id).is_some_and(|r| r.from == from) {
            return map.remove(conversation_id);
        }
        None
    }
}

/// May `user_id` be rung in `conversation_id` by `from` RIGHT NOW: both still have standing in
/// the call, and no block between the two (in a group too: a blocker is never rung by the person
/// they blocked). Fails closed.
async fn may_be_rung(state: &AppState, conversation_id: &str, user_id: &str, from: &str) -> bool {
    matches!(standing(state, conversation_id, user_id).await, Ok(true))
        && matches!(standing(state, conversation_id, from).await, Ok(true))
        && matches!(crate::safety::pair_blocked(state, from, user_id).await, Ok(false))
}

/// The `dm_ring` payloads `user_id` should still be shown, re-authorized at the time of asking.
/// The caller decides whether the asking session may have them ([`CAP_DM_CALLS`]).
pub(crate) async fn pending_rings(state: &AppState, user_id: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for (conversation_id, ring) in state.dm_rings.for_user(user_id, now_ms()) {
        if may_be_rung(state, &conversation_id, user_id, &ring.from).await {
            out.push(ring.payload(&conversation_id, true));
        }
    }
    out
}

/// Is a DM ring for `user_id` still live, for a session that may be woken for one?
pub(crate) async fn ring_live_for(state: &AppState, session_hash: &[u8], user_id: &str) -> bool {
    !state.dm_rings.for_user(user_id, now_ms()).is_empty() && session_has(state, session_hash, CAP_DM_CALLS).await
}

/// `GET /api/dm-rings`: empty for a session that did not declare [`CAP_DM_CALLS`].
async fn list_rings(State(state): State<AppState>, auth: AuthUser) -> Result<Json<Value>, ApiError> {
    if !session_has(&state, &auth.session_hash, CAP_DM_CALLS).await {
        return Ok(Json(json!({ "rings": [] })));
    }
    Ok(Json(json!({ "rings": pending_rings(&state, &auth.user_id).await })))
}

/// A call wake for every gateway-registered install of `user_ids` whose session declared
/// [`CAP_DM_CALLS`]; nothing for the others. Best effort.
pub(crate) async fn wake_capable(state: &AppState, user_ids: &[String]) {
    for user_id in user_ids {
        let rows: Vec<(String, Vec<u8>, Option<String>)> = sqlx::query_as(
            "SELECT r.id, r.session_hash, s.capabilities FROM push_registrations r JOIN sessions s ON s.token_hash = r.session_hash WHERE r.user_id = $1",
        )
        .bind(user_id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        let topics = [user_topic(user_id)];
        for (id, session_hash, caps) in rows {
            if caps.is_some_and(|c| c.split(',').any(|x| x.trim() == CAP_DM_CALLS)) {
                state.waker.wake(state, id, &session_hash, crate::gateway::Kind::Call, &topics);
            }
        }
    }
}

/// "I am calling": ring the conversation's other participants. Connected devices get a
/// `dm_ring` event, sleeping ones a contentless call wake; both only for sessions that declared
/// [`CAP_DM_CALLS`]. Rate-limited per caller (per conversation, and together with room rings).
async fn ring(State(state): State<AppState>, auth: AuthUser, Path(conversation_id): Path<String>) -> Result<Json<Value>, ApiError> {
    let people = callable(&state, &conversation_id, &auth.user_id).await?;
    state.limiter.check(&format!("dmring:{}:{conversation_id}", auth.user_id), 3, crate::limiter::MINUTE)?;
    state.limiter.check(&format!("ring:{}", auth.user_id), 6, crate::limiter::MINUTE)?;
    let mut targets = Vec::new();
    for user_id in people.iter().filter(|p| **p != auth.user_id) {
        if may_be_rung(&state, &conversation_id, user_id, &auth.user_id).await {
            targets.push(user_id.clone());
        }
    }
    let now = now_ms();
    let active = DmRing {
        ring_id: crate::state::new_id(),
        from: auth.user_id.clone(),
        is_group: people.len() > 2,
        targets: targets.iter().cloned().collect(),
        expires_at: now + RING_TTL_MS,
    };
    let payload = active.payload(&conversation_id, false);
    if !targets.is_empty() {
        // One ring per conversation: one that was still ringing stops where it rang.
        if let Some(replaced) = state.dm_rings.start(&conversation_id, active, now) {
            for user_id in &replaced.targets {
                state.rt.publish(&user_topic(user_id), "dm_ring_cancel", json!({ "conversation_id": conversation_id, "ring_id": replaced.ring_id, "reason": "replaced" }));
            }
        }
    }
    for user_id in &targets {
        state.rt.publish(&user_topic(user_id), "dm_ring", payload.clone());
    }
    wake_capable(&state, &targets).await;
    Ok(Json(json!({ "rang": targets.len(), "ring_id": payload["ring_id"], "expires_at": payload["expires_at"] })))
}

/// The caller hung up before anyone answered: stop the ring everywhere.
async fn cancel_ring(State(state): State<AppState>, auth: AuthUser, Path(conversation_id): Path<String>) -> Result<Json<Value>, ApiError> {
    crate::messages::require_dm_participant(&state, &conversation_id, &auth.user_id).await?;
    let Some(ring) = state.dm_rings.cancel(&conversation_id, &auth.user_id) else { return Ok(Json(json!({ "cancelled": false }))) };
    for user_id in &ring.targets {
        state.rt.publish(&user_topic(user_id), "dm_ring_cancel", json!({ "conversation_id": conversation_id, "ring_id": ring.ring_id, "reason": "cancelled" }));
    }
    Ok(Json(json!({ "cancelled": true })))
}

/// "Decline" on one device: stop the ring on this account's other devices, and tell the caller
/// (a 1:1 caller's screen can then say so instead of ringing on).
async fn decline_ring(State(state): State<AppState>, auth: AuthUser, Path(conversation_id): Path<String>) -> Result<Json<Value>, ApiError> {
    crate::messages::require_dm_participant(&state, &conversation_id, &auth.user_id).await?;
    let Some(ring) = state.dm_rings.stop_for(&conversation_id, &auth.user_id) else { return Ok(Json(json!({ "declined": false }))) };
    state.rt.publish(&user_topic(&auth.user_id), "dm_ring_cancel", json!({ "conversation_id": conversation_id, "ring_id": ring.ring_id, "reason": "declined" }));
    state.rt.publish(&user_topic(&ring.from), "dm_ring_declined", json!({ "conversation_id": conversation_id, "ring_id": ring.ring_id, "user_id": auth.user_id }));
    Ok(Json(json!({ "declined": true })))
}

// ---- who is in a direct-message call ----

/// Publish a DM room's roster to the conversation's current participants, each on their own
/// `user:` topic (never a `server:` topic), as `dm_voice_state`.
pub(crate) async fn publish_voice_state(state: &AppState, conversation_id: &str, payload: Value) {
    let Ok(people) = participants(state, conversation_id).await else { return };
    for user_id in people {
        state.rt.publish(&user_topic(&user_id), "dm_voice_state", payload.clone());
    }
}

/// The `dm_voice_state` payloads of the DM calls going on in `user_id`'s conversations.
pub(crate) async fn visible_voice_states(state: &AppState, user_id: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for (conversation_id, payload) in state.voice_states.dm_snapshot() {
        if matches!(crate::messages::require_dm_participant(state, &conversation_id, user_id).await, Ok(())) {
            out.push(payload);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring(from: &str, targets: &[&str], expires_at: i64) -> DmRing {
        DmRing { ring_id: "r".into(), from: from.into(), is_group: targets.len() > 1, targets: targets.iter().map(|t| t.to_string()).collect(), expires_at }
    }

    #[test]
    fn the_ring_store_stops_per_person_and_only_the_caller_cancels() {
        let rings = DmRings::default();
        rings.start("c", ring("alice", &["bob", "carol"], 100), 0);
        assert_eq!(rings.for_user("bob", 50).len(), 1);
        assert!(rings.for_user("bob", 100).is_empty(), "expired");
        assert!(rings.cancel("c", "bob").is_none(), "only the caller cancels");
        assert_eq!(rings.answered("c", "bob").as_deref(), Some("r"));
        assert!(rings.answered("c", "bob").is_none(), "once");
        assert!(rings.for_user("bob", 50).is_empty());
        assert_eq!(rings.for_user("carol", 50).len(), 1);
        assert!(rings.stop_for("c", "carol").is_some());
        assert!(rings.lock().is_empty(), "nobody left to ring: gone");
        // A second ring in the same conversation hands back the one it replaced.
        assert!(rings.start("c", ring("alice", &["bob"], 100), 0).is_none());
        assert_eq!(rings.start("c", ring("bob", &["alice"], 100), 0).map(|r| r.from).as_deref(), Some("alice"));
    }

    #[test]
    fn the_dm_prefix_is_tested_before_the_room_prefix() {
        assert!(DM_ROOM_PREFIX.starts_with(crate::voice::ROOM_PREFIX), "readers must test the DM prefix first");
    }
}
