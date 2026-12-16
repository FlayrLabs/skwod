//! 0.57: direct-message calls (docs/CALLS-1TO1-AND-SCREENSHARE.md).
//!
//! The call runs through the host's call service like a voice room (room `skwod-dm-<id>`), and
//! its media is end-to-end encrypted the same way: each device makes a random frame key per call
//! and sends it, sealed, in `Content::DmVoiceKey`. What differs is WHO gets it:
//!
//! - only people this device has the conversation **bound** to (`guard.dm_peers`: fixed at the
//!   conversation's first use here, from a sealed message or the user's own act), never the
//!   host's participant list — so the host cannot add a listener;
//! - intersected with who is in the room right now (a leaver triggers a new key at the next
//!   index, as in a voice room);
//! - only the devices a direct message to them would go to (`resolve_dm_targets`): a contact
//!   whose key change is on hold here gets nothing. Calling a held contact in a 1:1 is refused
//!   up front ([`Engine::dm_call_ready`]).
//!
//! A key is accepted only from someone the conversation is bound to, and only for a DM call: the
//! call's scope is typed ([`super::CallScope`]), so a conversation's key never feeds a voice
//! room's call or the reverse, whatever ids the host mints.

use std::collections::{BTreeSet, HashSet};
use std::time::Instant;

use skwod_crypto::DeviceAddress;

use super::{enc, CallScope, Content, Engine, EngineError, MAX_PENDING_VOICE, MAX_PENDING_VOICE_PER_SENDER, MAX_SERVER_ARRAY, PENDING_VOICE_TTL, VOICE_KEYRING};

/// The most people in a direct-message call (the host refuses more).
pub const MAX_CALL_PEOPLE: usize = 10;
/// The session capability that makes the host ring this app for direct-message calls.
pub const CAP_DM_CALLS: &str = "dm_calls";

/// A direct-message call ringing for this account: `(conversation id, from user, ring id,
/// expires at ms, is_group)`.
pub type DmRing = (String, String, String, i64, bool);

impl Engine {
    /// File a received media key under its call (only a call THIS device is in), or keep it
    /// briefly in a small per-sender buffer in case we are just joining. A key for an unknown
    /// call never creates a call entry (that used to evict the live call's keys).
    pub(super) fn take_voice_key(&mut self, sender: DeviceAddress, scope: CallScope, call_id: String, index: u32, key: Vec<u8>) {
        debug_assert!(index < VOICE_KEYRING && key.len() == 32);
        match self.voice.iter_mut().find(|c| c.scope == scope && c.call_id == call_id) {
            Some(call) => {
                call.peers.entry(sender.user_id).or_default().insert(index, key);
            }
            None => {
                self.pending_voice.retain(|p| p.5.elapsed() < PENDING_VOICE_TTL);
                let of_sender: Vec<usize> = self.pending_voice.iter().enumerate().filter(|(_, p)| p.0 == sender.user_id).map(|(i, _)| i).collect();
                if of_sender.len() >= MAX_PENDING_VOICE_PER_SENDER {
                    self.pending_voice.remove(of_sender[0]);
                }
                if self.pending_voice.len() >= MAX_PENDING_VOICE {
                    self.pending_voice.remove(0);
                }
                self.pending_voice.push((sender.user_id, scope, call_id, index, key, Instant::now()));
            }
        }
    }

    /// Everything this app tells the host it understands, in one list: the host keeps one list
    /// per session and each `PUT /api/auth/capabilities` replaces it. Bot accounts always (this
    /// core shows them), direct-message call rings once the app opted in.
    pub(super) fn capability_list(&self) -> Vec<&'static str> {
        let mut caps = vec![super::bots::CAP_BOTS_NAME];
        if self.dm_calls_on {
            caps.push(CAP_DM_CALLS);
        }
        caps
    }

    /// The app can show direct-message call rings on this session: tell the host (with the rest
    /// of what this app understands), kept with the session and carried over when its token
    /// rotates. `Ok(false)` from a host that does not know the route (older than 0.57) or did
    /// not keep `dm_calls`.
    pub async fn enable_dm_calls(&mut self) -> Result<bool, EngineError> {
        self.dm_calls_on = true;
        let caps = self.capability_list();
        match self.api.put("/api/auth/capabilities", serde_json::json!({ "capabilities": caps })).await {
            Ok(v) => {
                self.bots.caps_sent = true;
                Ok(v["capabilities"].as_array().is_some_and(|kept| kept.iter().any(|k| k.as_str() == Some(CAP_DM_CALLS))))
            }
            Err(crate::client::ClientError::Status { status: 404 | 405, .. }) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// A LiveKit token for a conversation's call: `(token, room, url)`.
    pub async fn dm_voice_token(&self, conversation_id: &str) -> Result<(String, String, Option<String>), EngineError> {
        let resp = self.api.post(&format!("/api/dms/{}/voice-token", enc(conversation_id)), serde_json::json!({})).await?;
        let token = resp["token"].as_str().ok_or(EngineError::Protocol("no voice token"))?.to_string();
        let room = resp["room"].as_str().unwrap_or_default().to_string();
        if room != format!("skwod-dm-{conversation_id}") {
            return Err(EngineError::Protocol("the host named another room"));
        }
        let url = resp["url"].as_str().map(str::to_string);
        Ok((token, room, url))
    }

    /// Ring the conversation's other participants. Returns how many the host rang.
    pub async fn ring_dm(&self, conversation_id: &str) -> Result<u32, EngineError> {
        let v = self.api.post(&format!("/api/dms/{}/ring", enc(conversation_id)), serde_json::json!({})).await?;
        Ok(v["rang"].as_u64().unwrap_or(0).min(u64::from(u32::MAX)) as u32)
    }

    /// The caller gives up before anyone answered.
    pub async fn cancel_dm_ring(&self, conversation_id: &str) -> Result<bool, EngineError> {
        let v = self.api.delete(&format!("/api/dms/{}/ring", enc(conversation_id))).await?;
        Ok(v["cancelled"].as_bool().unwrap_or(false))
    }

    /// Decline a ring on this device: the account's other devices stop ringing, and the caller
    /// is told.
    pub async fn decline_dm_ring(&self, conversation_id: &str) -> Result<bool, EngineError> {
        let v = self.api.post(&format!("/api/dms/{}/ring/decline", enc(conversation_id)), serde_json::json!({})).await?;
        Ok(v["declined"].as_bool().unwrap_or(false))
    }

    /// Direct-message calls ringing for this account right now (`GET /api/dm-rings`); empty
    /// from a host older than 0.57 and for a session that did not declare [`CAP_DM_CALLS`].
    pub async fn pending_dm_rings(&self) -> Result<Vec<DmRing>, EngineError> {
        let v = match self.api.get("/api/dm-rings").await {
            Ok(v) => v,
            Err(crate::client::ClientError::Status { status: 404, .. }) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        Ok(v["rings"]
            .as_array()
            .into_iter()
            .flatten()
            .take(MAX_SERVER_ARRAY)
            .filter_map(|r| {
                let conversation_id = r["conversation_id"].as_str().filter(|c| !c.is_empty() && c.len() <= 128)?;
                let from = r["from"].as_str().filter(|f| !f.is_empty() && f.len() <= 128)?;
                Some((
                    conversation_id.to_string(),
                    from.to_string(),
                    r["ring_id"].as_str().unwrap_or_default().chars().take(128).collect(),
                    r["expires_at"].as_i64().unwrap_or_default(),
                    r["is_group"].as_bool().unwrap_or(false),
                ))
            })
            .collect())
    }

    /// The people (never us) a call in `conversation_id` is with, bound to exactly `peers` on
    /// first use like a direct message the user sends. `peers` is who the app addressed — the
    /// same list it sends the conversation's messages to — never a list taken from the host.
    fn bind_call(&mut self, conversation_id: &str, peers: &[String], me: &str) -> Result<BTreeSet<String>, EngineError> {
        let addressed: BTreeSet<String> = peers.iter().filter(|p| p.as_str() != me).cloned().collect();
        if addressed.is_empty() || addressed.len() + 1 > MAX_CALL_PEOPLE {
            return Err(EngineError::Protocol("a call is with 1 to 9 other people"));
        }
        if !self.bind_conversation(conversation_id, &addressed) {
            return Err(EngineError::Protocol("that conversation is with someone else"));
        }
        Ok(self.conversation_binding(conversation_id).cloned().unwrap_or(addressed))
    }

    /// Pre-join check for a direct-message call: this device can do call E2EE (registered, a
    /// sender certificate), the conversation is (or becomes) bound to `peers`, and — in a 1:1 —
    /// the other person's key change is not on hold here (`IdentityChanged`: the same "waiting
    /// for you to accept their new key" a direct message gets). The app refuses to join on error.
    pub async fn dm_call_ready(&mut self, conversation_id: &str, peers: &[String]) -> Result<(), EngineError> {
        let local = self.local()?;
        let bound = self.bind_call(conversation_id, peers, &local.user_id)?;
        if bound.len() == 1 {
            let peer = bound.iter().next().expect("one");
            if self.contact_held(peer) {
                return Err(EngineError::IdentityChanged(peer.clone()));
            }
            if self.blocked.contains(peer) {
                return Err(EngineError::Protocol("blocked"));
            }
        }
        self.ensure_cert().await?;
        Ok(())
    }

    /// Media keys for one direct-message call, as `(user_id, 32-byte key, key_index)`, own key
    /// LAST — the same contract as `voice_sync`. `call_id` is the LiveKit room session id;
    /// `participants` the users in the room right now. Keys go only to the bound people who are
    /// in the room ([`Engine::bind_call`]), to the devices a direct message to them would go to;
    /// a leaver triggers a fresh key at the next index sent only to those who remain. Only keys
    /// of bound people in the room are returned. Empty never happens: on any refusal this errors,
    /// and the app must not join (ADR-007).
    pub async fn dm_voice_sync(
        &mut self,
        conversation_id: &str,
        peers: &[String],
        my_user_id: &str,
        call_id: &str,
        participants: &[String],
    ) -> Result<Vec<(String, Vec<u8>, u32)>, EngineError> {
        if call_id.is_empty() || call_id.len() > 128 || conversation_id.is_empty() || conversation_id.len() > 128 {
            return Err(EngineError::Protocol("bad call"));
        }
        let local = self.local()?;
        let bound = self.bind_call(conversation_id, peers, &local.user_id)?;
        let _ = self.sync_inbox().await;
        let in_room: HashSet<&str> = participants.iter().map(String::as_str).collect();
        let present: Vec<String> = bound.iter().filter(|p| in_room.contains(p.as_str()) && !self.blocked.contains(*p)).cloned().collect();
        let mut targets: Vec<DeviceAddress> = Vec::new();
        // People whose devices could not be looked up this time (a network error): they keep
        // what they hold — no rotation, their keys still used — until the next look decides.
        let mut unsure: BTreeSet<String> = BTreeSet::new();
        for peer in &present {
            // One person at a time: a held contact (or one with no device) is skipped, not the
            // whole call.
            match self.resolve_dm_targets(&local, &[peer]).await {
                Ok(devices) => targets.extend(devices.into_iter().flatten().filter(|d| d != &local && d.user_id != local.user_id)),
                Err(EngineError::IdentityChanged(_)) | Err(EngineError::Protocol(_)) => {}
                Err(_) => {
                    unsure.insert(peer.clone());
                }
            }
        }
        let target_users: BTreeSet<String> = targets.iter().map(|d| d.user_id.clone()).collect();
        let kept = |u: &String| target_users.contains(u) || unsure.contains(u);
        let scope = CallScope::Dm(conversation_id.to_string());

        let call = self.call_entry(&scope, call_id);
        if call.audience.iter().any(|u| !kept(u)) {
            call.own_key = skwod_crypto::random_bytes::<32>().to_vec();
            call.own_index = (call.own_index + 1) % VOICE_KEYRING;
            call.sent_to.clear();
            call.audience.clear();
        }
        let need: Vec<DeviceAddress> = targets.into_iter().filter(|d| !call.sent_to.contains(d)).collect();
        let content = Content::DmVoiceKey { conversation_id: conversation_id.to_string(), call_id: call_id.to_string(), index: call.own_index, key: call.own_key.clone() };
        if !need.is_empty() {
            if let Ok(delivered) = self.send_content(&need, &content).await {
                let call = self.call_entry(&scope, call_id);
                call.audience.extend(delivered.iter().map(|d| d.user_id.clone()));
                call.sent_to.extend(delivered);
            }
        }
        let call = self.call_entry(&scope, call_id);
        let mut out = Vec::new();
        for (user, keys) in &call.peers {
            if user == my_user_id || !kept(user) {
                continue;
            }
            for (index, key) in keys {
                out.push((user.clone(), key.clone(), *index));
            }
        }
        out.push((my_user_id.to_string(), call.own_key.clone(), call.own_index));
        Ok(out)
    }
}
