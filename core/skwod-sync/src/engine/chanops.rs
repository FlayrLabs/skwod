//! 0.58: channel rename with bound names, channel delete by owner statement, and pins
//! (docs/CHANNEL-RENAME-DELETE.md, docs/THREADS-PINS-REPLIES.md "Pinned messages",
//! docs/RETENTION.md "Owner statements").
//!
//! **Bound names.** A renamed (or newly created) channel's name is sealed under the space key
//! with AAD `skwod/channel-name-v2|<server_id>|<channel_id>` over `{v, name, topic, by, at}`. A
//! bound name opened under any other channel fails; an `at` older than the newest accepted for
//! the channel, or more than 10 minutes ahead, is refused; once a bound name was seen for a
//! channel its legacy (shared-AAD) name is never shown again. Persisted in section `0xA9`.
//!
//! **Owner statements.** A `channel-delete` statement counts only if it is signed by a device
//! this device trusts as the PINNED owner's (`trusted_owner` + `approver_identity`, the rule
//! member approvals use), is for a channel this device has CONFIRMED in that very server
//! (`channel_bound_to`, the rule channel clears use), has a `seq` above any accepted for it, and
//! is not dated more than 10 minutes ahead. Then the channel's keys and placement go here and
//! the application wipes its cached copy (`take_channel_wipes`, applied before the state that
//! no longer lists the wipe is stored). Accepted statements and wiped channels persist in section
//! `0xA8`, so a later listing or page cannot bring the channel back. Anything else — no
//! statement, a non-owner's, a channel only listed here — deletes nothing: invariant 8.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use skwod_crypto::aead;
use skwod_crypto::link::{self, OwnerStatement};
use skwod_crypto::Uuid;

use super::rest::checked_server_name;
use super::{enc, now_ms, Engine, EngineError, MAX_SERVER_ARRAY};
use crate::cache::canonical_channel_id;
use crate::client::ClientError;

/// State section: accepted owner statements and wiped channels.
pub(super) const SECTION_OWNER_STATEMENTS: u8 = 0xA8;
/// State section: the newest bound-name time accepted per channel.
pub(super) const SECTION_CHANNEL_NAMES: u8 = 0xA9;
/// Op name of the device proof a channel deletion carries.
pub const DELETE_CHANNEL_OP: &str = "delete-channel";
/// A bound name or a statement dated further ahead than this is refused.
const SKEW_MS: i64 = 10 * 60 * 1000;
/// Entries kept per map, at most (the oldest go first).
const MAX_ENTRIES: usize = 4096;
/// Statements read per sync, at most.
const MAX_STATEMENTS_READ: usize = 1000;
/// A skwod's statements are fetched at most this often unless asked explicitly.
const STATEMENT_SYNC_GAP_MS: i64 = 30_000;
/// Pins a channel holds on the host, at most (`server/src/pins.rs`).
pub const MAX_PINS: usize = 50;

fn name_aad(server_id: &str, channel_id: &str) -> Vec<u8> {
    format!("skwod/channel-name-v2|{server_id}|{channel_id}").into_bytes()
}

/// What a bound channel name seals.
#[derive(Serialize, Deserialize)]
struct ChannelNameV2 {
    v: u8,
    name: String,
    topic: Option<String>,
    /// The renaming user (shown nowhere, checked against nothing yet).
    by: String,
    /// The renamer's clock, ms.
    at: i64,
}

/// An accepted owner statement: the highest `seq` and its body.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub(super) struct Accepted {
    pub seq: u64,
    pub body: String,
}

/// Section `0xA8`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub(super) struct StatementsState {
    /// `"<server>|<kind>|<object>"` → the newest accepted statement.
    pub accepted: BTreeMap<String, Accepted>,
    /// Channel → server: deleted by a valid owner statement and wiped here. Never listed again.
    pub wiped: BTreeMap<String, String>,
    /// Channels whose cached copy the application has still to wipe.
    pub pending_wipes: Vec<String>,
}

/// Engine-side state of this module.
#[derive(Default)]
pub(super) struct ChanOps {
    pub statements: StatementsState,
    /// Channel → the newest bound-name `at` accepted (section `0xA9`).
    pub names: BTreeMap<String, i64>,
    /// Server → when its statements were last fetched (memory only).
    pub synced_at: BTreeMap<String, i64>,
    /// 0.58 retention (`retention.rs`, memory only; the accepted statement itself is in
    /// `statements.accepted` under `"<server>|retention|"`).
    pub retention: super::retention::RetentionMemory,
}

impl ChanOps {
    pub(super) fn export_statements(&self) -> Vec<u8> {
        postcard::to_stdvec(&self.statements).expect("engine state serialization is infallible")
    }

    pub(super) fn export_names(&self) -> Vec<u8> {
        postcard::to_stdvec(&self.names).expect("engine state serialization is infallible")
    }

    /// Absent or unreadable (a state from before 0.58): nothing accepted, no name bound.
    pub(super) fn import(statements: Option<&[u8]>, names: Option<&[u8]>) -> Self {
        ChanOps {
            statements: statements.and_then(|b| postcard::from_bytes(b).ok()).unwrap_or_default(),
            names: names.and_then(|b| postcard::from_bytes(b).ok()).unwrap_or_default(),
            synced_at: BTreeMap::new(),
            retention: Default::default(),
        }
    }
}

fn bounded<V>(map: &mut BTreeMap<String, V>) {
    while map.len() > MAX_ENTRIES {
        map.pop_first();
    }
}

/// The name rules (the skwod-name rules), in channel words.
pub fn checked_channel_name(name: &str) -> Result<String, EngineError> {
    checked_server_name(name).map_err(|_| EngineError::TooLarge("A channel name needs 1 to 100 characters, with no line breaks, control or invisible characters."))
}

/// One pin as the host lists it. `pinned_by` and `pinned_at` are the host's claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRecord {
    pub message_id: String,
    pub pinned_by: Option<String>,
    pub pinned_at: i64,
    pub author_id: Option<String>,
    pub created_at: i64,
}

impl Engine {
    // ---- bound names ----

    /// Seal `name` (and `topic`) as the bound name of `channel_id` in `server_id`, dated above
    /// anything this device accepted for it. Returns (sealed, at); nothing is recorded until the
    /// host took it ([`Self::note_channel_name`]).
    fn seal_channel_name(&self, key: &[u8; 32], server_id: &str, channel_id: &str, name: &str, topic: Option<&str>, by: &str) -> Result<(String, i64), EngineError> {
        let seen = self.chanops.names.get(channel_id).copied().unwrap_or(0);
        let at = (now_ms() as i64).max(seen.saturating_add(1));
        let plain = postcard::to_stdvec(&ChannelNameV2 { v: 1, name: name.to_string(), topic: topic.map(str::to_string), by: by.to_string(), at }).map_err(|_| EngineError::Serde)?;
        Ok((B64.encode(aead::seal(key, &name_aad(server_id, channel_id), &plain)), at))
    }

    fn note_channel_name(&mut self, channel_id: &str, at: i64) {
        let stored = self.chanops.names.entry(channel_id.to_string()).or_insert(0);
        *stored = (*stored).max(at);
        bounded(&mut self.chanops.names);
    }

    /// The name to show for a listed channel: `(name, bound)`. A bound name that opens for
    /// exactly this server and channel and passes the time and name rules wins (and moves the
    /// floor up); once one has been seen, nothing else is shown (`None`); before that, the
    /// legacy name.
    pub(super) fn listed_channel_name(&mut self, server_id: &str, channel_id: &str, listing: &serde_json::Value) -> (Option<String>, bool) {
        if let (Some(key), Some(sealed)) = (self.spaces.get(server_id).copied(), listing["name_v2_ciphertext"].as_str().and_then(|s| B64.decode(s).ok())) {
            if let Some(v2) = aead::open(&key, &name_aad(server_id, channel_id), &sealed).and_then(|p| postcard::from_bytes::<ChannelNameV2>(&p).ok()) {
                let seen = self.chanops.names.get(channel_id).copied().unwrap_or(0);
                if v2.v == 1 && v2.at >= seen && v2.at <= now_ms() as i64 + SKEW_MS {
                    if let Ok(name) = checked_channel_name(&v2.name) {
                        self.note_channel_name(channel_id, v2.at);
                        return (Some(name), true);
                    }
                }
            }
        }
        if self.chanops.names.contains_key(channel_id) {
            return (None, false);
        }
        (listing["name_ciphertext"].as_str().and_then(|ct| self.decrypt_name(server_id, ct)), false)
    }

    /// Give a channel we just created its bound name (create-then-seal: the id is the host's, so
    /// the name could not be bound before). An older host ignores the field.
    pub(super) async fn bind_new_channel_name(&mut self, server_id: &str, channel_id: &str, key: &[u8; 32], name: &str) {
        let Ok(by) = self.local().map(|l| l.user_id) else { return };
        let Ok((sealed, at)) = self.seal_channel_name(key, server_id, channel_id, name, None, &by) else { return };
        // The floor goes up only when a listing serves a bound name that opens
        // (`listed_channel_name`): a host from before 0.58 answers 200 and keeps nothing, and the
        // creator must then go on seeing the legacy name.
        let _ = (self.api.patch(&format!("/api/channels/{}", enc(channel_id)), serde_json::json!({ "name_v2_ciphertext": sealed })).await, at);
    }

    /// Rename a channel (the host lets members with Manage Channels). Writes the bound name and
    /// the legacy form older apps read. Returns the name as stored (trimmed).
    pub async fn rename_channel(&mut self, channel_id: &str, name: &str, topic: Option<&str>) -> Result<String, EngineError> {
        let name = checked_channel_name(name)?;
        let topic = topic.map(str::trim).filter(|t| !t.is_empty());
        if topic.is_some_and(|t| t.chars().count() > 1024) {
            return Err(EngineError::TooLarge("A channel topic can be at most 1024 characters."));
        }
        let server_id = self.channel_server(channel_id).await?;
        let key = *self.spaces.get(&server_id).ok_or(EngineError::Protocol("no space key for server"))?;
        let by = self.local()?.user_id;
        let (sealed, at) = self.seal_channel_name(&key, &server_id, channel_id, &name, topic, &by)?;
        let mut body = serde_json::json!({ "name_ciphertext": Self::seal_name(&key, &name), "name_v2_ciphertext": sealed });
        if let Some(t) = topic {
            body["topic_ciphertext"] = serde_json::json!(Self::seal_name(&key, t));
        }
        self.api.patch(&format!("/api/channels/{}", enc(channel_id)), body).await?;
        // Not recorded here (see `bind_new_channel_name`): only a listing that serves it back.
        let _ = at;
        Ok(name)
    }

    // ---- owner statements and channel delete ----

    /// Has a valid owner statement deleted (and this device wiped) `channel_id`?
    pub fn channel_wiped(&self, channel_id: &str) -> bool {
        self.chanops.statements.wiped.contains_key(channel_id)
    }

    /// The channels whose cached copy the application must wipe now: the channel and aux
    /// scopes, its reactions, read and sync markers, queued sends and cached files.
    pub fn take_channel_wipes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.chanops.statements.pending_wipes)
    }

    /// The application could not wipe `channel_id`'s cached copy (no cache attached, a database
    /// error): keep it queued, so the next persist tries again.
    pub fn requeue_channel_wipe(&mut self, channel_id: String) {
        if canonical_channel_id(&channel_id) && !self.chanops.statements.pending_wipes.contains(&channel_id) {
            self.chanops.statements.pending_wipes.push(channel_id);
        }
    }

    /// What this ENGINE holds of a channel: our sender key and every received one, its
    /// placement, clears and placeholders waiting for a resend. The cache is the application's
    /// (it is told through [`Self::take_channel_wipes`]).
    pub(super) fn forget_channel_here(&mut self, channel_id: &str) {
        self.cc_forget_channel(channel_id);
        let scope = format!("channel:{channel_id}");
        if let (Some(key), Ok(local)) = (self.send_keys.remove(&scope), self.local()) {
            self.store.delete_sender_key(&local, Uuid::from_bytes(key.distribution_id));
        }
        let dropped: Vec<String> = self.recv_keys.iter().filter(|(_, r)| r.scope == scope).map(|(id, _)| id.clone()).collect();
        for id in dropped {
            if let (Some(r), Ok(uuid)) = (self.recv_keys.remove(&id), id.parse::<Uuid>()) {
                self.store.delete_sender_key(&r.sender, uuid);
            }
            self.recv_order.retain(|o| o != &id);
        }
        let mark = format!("{scope}|");
        self.b45.v3_seen.retain(|k, _| !k.starts_with(&mark));
        self.acct.retry_asked.retain(|_, a| a.scope.as_deref() != Some(scope.as_str()));
        self.guard.channel_clears.retain(|(c, _)| c != channel_id);
        self.guard.channel_servers.remove(channel_id);
        self.channel_servers.remove(channel_id);
        self.listed_channels.retain(|c| c != channel_id);
        self.chanops.names.remove(channel_id);
    }

    /// The user's own "Delete my copy" of a channel: the engine's part (keys, placement) and the
    /// cache wipe. Never something the host can ask for.
    pub fn forget_channel_copy(&mut self, channel_id: &str) {
        if !canonical_channel_id(channel_id) {
            return;
        }
        self.forget_channel_here(channel_id);
        if !self.chanops.statements.pending_wipes.iter().any(|c| c == channel_id) {
            self.chanops.statements.pending_wipes.push(channel_id.to_string());
        }
    }

    fn statement_key(st: &OwnerStatement) -> String {
        format!("{}|{}|{}", st.server_id, st.kind, st.object)
    }

    /// Act on a valid `channel-delete` statement: wipe the channel here if this device has it
    /// confirmed in that server (or `ours`: this device made the deletion), and only then record
    /// the statement as taken. One for a channel only listed here is not recorded, so it is
    /// looked at again on every sync (it changes nothing until the channel is confirmed).
    fn accept_channel_delete(&mut self, st: &OwnerStatement, ours: bool) {
        if ours || self.channel_bound_to(&st.object, &st.server_id) {
            self.chanops.statements.accepted.insert(Self::statement_key(st), Accepted { seq: st.seq, body: st.body.clone() });
            bounded(&mut self.chanops.statements.accepted);
            self.forget_channel_here(&st.object);
            self.chanops.statements.wiped.insert(st.object.clone(), st.server_id.clone());
            bounded(&mut self.chanops.statements.wiped);
            if !self.chanops.statements.pending_wipes.iter().any(|c| c == &st.object) {
                self.chanops.statements.pending_wipes.push(st.object.clone());
            }
        }
    }

    /// Check one statement as served, all but its signer: `Some` only for a well-formed,
    /// canonical `channel-delete` of `server_id`, not dated ahead, newer than any taken.
    fn checked_statement(&self, server_id: &str, v: &serde_json::Value) -> Option<(OwnerStatement, Vec<u8>)> {
        let st = OwnerStatement {
            v: u8::try_from(v["v"].as_u64()?).ok()?,
            kind: v["kind"].as_str()?.to_string(),
            server_id: v["server_id"].as_str()?.to_string(),
            object: v["object"].as_str()?.to_string(),
            body: v["body"].as_str()?.to_string(),
            seq: v["seq"].as_u64()?,
            at: v["at"].as_i64()?,
            device_id: v["device_id"].as_str()?.to_string(),
        };
        let sig = v["signature"].as_str().filter(|s| s.len() <= 200).and_then(|s| B64.decode(s).ok())?;
        if st.server_id != server_id || st.kind != link::STATEMENT_CHANNEL_DELETE || !canonical_channel_id(&st.object) || !st.well_formed() {
            return None;
        }
        link::parse_channel_delete_body(&st.body)?;
        if st.at > now_ms() as i64 + SKEW_MS {
            return None;
        }
        if self.chanops.statements.accepted.get(&Self::statement_key(&st)).is_some_and(|a| a.seq >= st.seq) {
            return None;
        }
        Some((st, sig))
    }

    /// Fetch `server_id`'s owner statements and act on every valid `channel-delete` (see the
    /// module notes). `force`: now, whatever the last fetch (the host's `channel_deleted`
    /// event, launch); else at most every 30 seconds. Returns how many channels were wiped. An
    /// older host (404) has none.
    pub async fn sync_channel_deletions(&mut self, server_id: &str, force: bool) -> Result<u32, EngineError> {
        let now = now_ms() as i64;
        if !force && self.chanops.synced_at.get(server_id).is_some_and(|t| now - t < STATEMENT_SYNC_GAP_MS) {
            return Ok(0);
        }
        self.chanops.synced_at.insert(server_id.to_string(), now);
        let resp = match self.api.get(&format!("/api/servers/{}/statements?kind={}", enc(server_id), link::STATEMENT_CHANNEL_DELETE)).await {
            Ok(v) => v,
            Err(ClientError::Status { status: 404, .. }) => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        self.reconfirm_owner(server_id).await;
        let Some(owner) = self.trusted_owner(server_id).cloned() else { return Ok(0) };
        let rows: Vec<serde_json::Value> = resp["statements"].as_array().into_iter().flatten().take(MAX_STATEMENTS_READ).cloned().collect();
        let (mut wiped, unknown_signer) = self.apply_channel_statements(server_id, &rows);
        self.pq_cosign_own_statements(server_id, &rows).await;
        if unknown_signer {
            // A device of the owner this one has not met yet: read the owner's devices
            // (chain-verified as always) once, then look again.
            let _ = self.refresh_devices_of(&owner).await;
            wiped += self.apply_channel_statements(server_id, &rows).0;
        }
        Ok(wiped)
    }

    /// Act on the `channel-delete` statements in `rows` (as the host served them for
    /// `server_id`). Returns how many channels were wiped, and whether any statement named an
    /// owner device this device does not know (the caller may refresh the owner's devices and
    /// call again; an accepted statement is never taken twice).
    pub(super) fn apply_channel_statements(&mut self, server_id: &str, rows: &[serde_json::Value]) -> (u32, bool) {
        let Some(owner) = self.trusted_owner(server_id).cloned() else { return (0, false) };
        let (mut wiped, mut unknown) = (0, false);
        for row in rows.iter().take(MAX_STATEMENTS_READ) {
            let Some((st, sig)) = self.checked_statement(server_id, row) else { continue };
            let Some(identity) = self.approver_identity(&owner, &st.device_id) else {
                unknown = true;
                continue;
            };
            if !self.pq_statement_ok(&st, &identity, &sig, row) {
                continue;
            }
            let before = self.chanops.statements.wiped.len();
            self.accept_channel_delete(&st, false);
            wiped += u32::from(self.chanops.statements.wiped.len() > before);
        }
        (wiped, unknown)
    }

    /// Delete a channel for everyone (the skwod's owner only; refused here for anyone else and
    /// on a host that keeps no owner statements). Signs a `channel-delete` statement and the
    /// `delete-channel` op over it with this device's identity key, then wipes this device's
    /// copy.
    pub async fn delete_channel(&mut self, channel_id: &str) -> Result<(), EngineError> {
        if !canonical_channel_id(channel_id) {
            return Err(EngineError::Protocol("unknown channel"));
        }
        let server_id = self.channel_server(channel_id).await?;
        let local = self.local()?;
        self.reconfirm_owner(&server_id).await;
        if self.trusted_owner(&server_id) != Some(&local.user_id) {
            return Err(EngineError::Protocol("only the skwod's owner can delete a channel"));
        }
        // A host from before 0.58 would delete without keeping the statement, and nobody else's
        // copy would go: refuse instead.
        match self.api.get(&format!("/api/servers/{}/statements?kind={}", enc(&server_id), link::STATEMENT_CHANNEL_DELETE)).await {
            Ok(_) => {}
            Err(ClientError::Status { status: 404, .. }) => return Err(EngineError::Protocol("update this skwod's server to delete channels")),
            Err(e) => return Err(e.into()),
        }
        self.ensure_bound().await?;
        let now = now_ms() as i64;
        let key = format!("{server_id}|{}|{channel_id}", link::STATEMENT_CHANNEL_DELETE);
        let seq = (now as u64).max(self.chanops.statements.accepted.get(&key).map_or(0, |a| a.seq.saturating_add(1)));
        let st = OwnerStatement {
            v: link::OWNER_STATEMENT_V1,
            kind: link::STATEMENT_CHANNEL_DELETE.into(),
            server_id: server_id.clone(),
            object: channel_id.to_string(),
            body: link::channel_delete_body(now),
            seq,
            at: now,
            device_id: local.device_id.clone(),
        };
        let sig = self.store.sign_owner_statement(&st)?;
        let proof = self.device_proof(DELETE_CHANNEL_OP, channel_id, &st.message())?;
        let mut body = serde_json::json!({ "statement": {
            "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
            "seq": st.seq, "at": st.at, "device_id": st.device_id, "signature": B64.encode(&sig),
        }});
        if let Some(pq) = self.pq_cosign_b64(&st.message()) {
            body["statement"]["pq_signature"] = serde_json::Value::String(pq);
        }
        self.api.signed(reqwest::Method::DELETE, &format!("/api/channels/{}", enc(channel_id)), Some(body), &proof).await?;
        self.accept_channel_delete(&st, true);
        Ok(())
    }

    /// Every channel id the host lists for `server_id` right now, readable or not (what
    /// "the host no longer lists it" is judged against).
    pub async fn hosted_channel_ids(&self, server_id: &str) -> Result<std::collections::HashSet<String>, EngineError> {
        let v = self.api.get(&format!("/api/servers/{}/channels", enc(server_id))).await?;
        let Some(arr) = v["channels"].as_array() else { return Err(EngineError::Protocol("channel list")) };
        Ok(arr.iter().take(MAX_SERVER_ARRAY).filter_map(|c| c["channel_id"].as_str().map(str::to_string)).collect())
    }

    // ---- pins ----

    /// The host's pin list for a channel (newest pin first, at most [`MAX_PINS`]). Only ids and
    /// the host's claims: the application shows a pinned message only from what it opened.
    pub async fn pins(&mut self, channel_id: &str) -> Result<Vec<PinRecord>, EngineError> {
        let v = self.api.get(&format!("/api/channels/{}/pins", enc(channel_id))).await?;
        let id_ok = |s: &&str| !s.is_empty() && s.len() <= 128;
        Ok(v["pins"]
            .as_array()
            .into_iter()
            .flatten()
            .take(MAX_PINS.min(MAX_SERVER_ARRAY))
            .filter_map(|p| {
                Some(PinRecord {
                    message_id: p["message_id"].as_str().filter(id_ok)?.to_string(),
                    pinned_by: p["pinned_by"].as_str().filter(id_ok).map(str::to_string),
                    pinned_at: p["pinned_at"].as_i64().unwrap_or_default(),
                    author_id: p["author_id"].as_str().filter(id_ok).map(str::to_string),
                    created_at: p["created_at"].as_i64().unwrap_or_default(),
                })
            })
            .collect())
    }

    /// Pin or unpin a message of a channel (the host needs Read and Manage Messages there).
    pub async fn set_pinned(&mut self, channel_id: &str, message_id: &str, pinned: bool) -> Result<(), EngineError> {
        let path = format!("/api/channels/{}/pins/{}", enc(channel_id), enc(message_id));
        if pinned {
            self.api.put(&path, serde_json::json!({})).await?;
        } else {
            self.api.delete(&path).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::LoadOutcome;
    use crate::client::ApiClient;
    use skwod_crypto::{DeviceAddress, SignalStore};

    fn engine(user: &str, device: &str) -> Engine {
        let mut e = Engine::new(ApiClient::new("http://localhost".to_string()));
        e.user_id = Some(user.to_string());
        e.device_id = Some(device.to_string());
        e
    }

    /// A pinned, live contact device under `identity`.
    fn pin(e: &mut Engine, user: &str, device: &str, identity: &[u8]) {
        let c = e.contacts.entry(user.to_string()).or_default();
        c.vouched.insert(device.to_string(), identity.to_vec());
        c.live.insert(device.to_string());
        e.store.accept_identity(&DeviceAddress::new(user, device), identity).unwrap();
        e.take_security_notices();
    }

    fn row(signer: &SignalStore, server: &str, channel: &str, device: &str, seq: u64, at: i64) -> serde_json::Value {
        let st = OwnerStatement {
            v: link::OWNER_STATEMENT_V1,
            kind: link::STATEMENT_CHANNEL_DELETE.into(),
            server_id: server.into(),
            object: channel.into(),
            body: link::channel_delete_body(at),
            seq,
            at,
            device_id: device.into(),
        };
        serde_json::json!({
            "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
            "seq": st.seq, "at": st.at, "device_id": st.device_id,
            "signature": B64.encode(signer.sign_owner_statement(&st).unwrap()),
        })
    }

    const C: &str = "3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b";
    const D: &str = "0b5c6e2a-1f3d-4c8e-9a7b-2d4f6e8a0c1e";
    const E: &str = "9d0c4a1b-7e2f-4b3a-8c5d-6e7f8a9b0c1d";

    /// Me, in skwod "srv" owned by "owner" (device o1, pinned), member bob (b1). Channel C is
    /// confirmed here and has our sender key; D is only listed.
    fn world() -> (Engine, SignalStore, SignalStore) {
        let mut me = engine("me", "m1");
        let (owner, bob) = (SignalStore::generate(), SignalStore::generate());
        pin(&mut me, "owner", "o1", &owner.identity_key());
        pin(&mut me, "bob", "b1", &bob.identity_key());
        me.pin_owner("srv", "owner", super::super::trust::OwnerSource::Invite);
        assert!(me.confirm_channel(C, "srv"));
        assert!(me.bind_channel(D, "srv"));
        me.ensure_send_key("channel:3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b").unwrap();
        (me, owner, bob)
    }

    #[test]
    fn only_the_pinned_owners_statement_for_a_confirmed_channel_wipes_it() {
        let (mut me, owner, bob) = world();
        let now = now_ms() as i64;
        let stranger = SignalStore::generate();
        let refused = [
            row(&stranger, "srv", C, "o1", 10, now),           // not the owner device's key
            row(&bob, "srv", C, "b1", 10, now),                // a member, not the owner
            row(&owner, "other", C, "o1", 10, now),            // for another skwod
            row(&owner, "srv", C, "o1", 10, now + 3_600_000),  // post-dated
            row(&owner, "srv", C, "o-unknown", 10, now),       // an owner device we do not know
        ];
        let (wiped, unknown) = me.apply_channel_statements("srv", &refused);
        assert_eq!(wiped, 0);
        assert!(unknown, "an unknown owner device asks for a refresh");
        assert!(me.take_channel_wipes().is_empty());
        assert!(me.send_keys.contains_key("channel:3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b") && !me.channel_wiped(C));
        // Another kind with a good signature is not a deletion either.
        let mut retention = row(&owner, "srv", C, "o1", 10, now);
        retention["kind"] = "retention".into();
        assert_eq!(me.apply_channel_statements("srv", &[retention]).0, 0);

        // The owner's: the channel goes (keys, placement), and the cache is told.
        assert_eq!(me.apply_channel_statements("srv", &[row(&owner, "srv", C, "o1", 10, now)]).0, 1);
        assert!(me.channel_wiped(C));
        assert!(!me.send_keys.contains_key("channel:3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b"), "our sender key for the channel is gone");
        assert!(!me.channel_bound_to(C, "srv") && !me.channel_servers.contains_key(C));
        // The wipe survives a restart until the application has done it.
        let mut again = engine("me", "m1");
        assert_eq!(again.load_state(&me.export_state()), LoadOutcome::Restored);
        assert_eq!(again.take_channel_wipes(), [C.to_string()]);
        assert_eq!(me.take_channel_wipes(), [C.to_string()]);
        assert!(me.take_channel_wipes().is_empty());
        // A replay (same or lower seq) does nothing more.
        let replays = [row(&owner, "srv", C, "o1", 10, now), row(&owner, "srv", C, "o1", 9, now)];
        assert_eq!(me.apply_channel_statements("srv", &replays).0, 0);
        assert!(me.take_channel_wipes().is_empty());
        // The wiped channel stays wiped after a restart (never listed or paged again).
        assert!(again.channel_wiped(C));

        // A channel only LISTED here (never opened, written in or created here): the statement
        // is accepted but nothing is wiped — the copy is kept and offered as a removed channel.
        assert_eq!(me.apply_channel_statements("srv", &[row(&owner, "srv", D, "o1", 11, now)]).0, 0);
        assert!(!me.channel_wiped(D) && me.take_channel_wipes().is_empty());
        // A channel confirmed in ANOTHER skwod is not this skwod's owner's to delete, even
        // with a valid signature from that owner.
        assert!(me.confirm_channel(E, "elsewhere"));
        assert_eq!(me.apply_channel_statements("srv", &[row(&owner, "srv", E, "o1", 13, now)]).0, 0);
        assert!(!me.channel_wiped(E) && me.channel_bound_to(E, "elsewhere"));
        // A host-chosen id that is not a channel id is never acted on.
        assert!(me.confirm_channel(":", "srv"));
        assert_eq!(me.apply_channel_statements("srv", &[row(&owner, "srv", ":", "o1", 14, now)]).0, 0);
        me.forget_channel_copy(":");
        assert!(me.take_channel_wipes().is_empty());
        // Without a pinned owner nothing counts.
        let mut lost = engine("me", "m1");
        pin(&mut lost, "owner", "o1", &owner.identity_key());
        assert!(lost.confirm_channel(C, "srv"));
        assert_eq!(lost.apply_channel_statements("srv", &[row(&owner, "srv", C, "o1", 12, now)]), (0, false));
    }

    #[test]
    fn a_bound_name_is_for_one_channel_only_and_never_goes_back() {
        let (mut me, _, _) = world();
        let key = [7u8; 32];
        me.spaces.insert("srv".into(), key);
        let legacy = Engine::seal_name(&key, "old name");
        let (sealed, at) = me.seal_channel_name(&key, "srv", C, "general", None, "me").unwrap();
        let listing = |v2: Option<&str>| serde_json::json!({ "name_ciphertext": legacy, "name_v2_ciphertext": v2 });
        // Sealing (a rename or create the host may not have kept: a host from before 0.58
        // answers 200 and drops the field) raises nothing: the legacy name still shows.
        assert_eq!(me.listed_channel_name("srv", C, &listing(None)), (Some("old name".into()), false));
        // Before any bound name: the legacy one.
        assert_eq!(me.listed_channel_name("srv", C, &listing(None)), (Some("old name".into()), false));
        // The bound name wins.
        assert_eq!(me.listed_channel_name("srv", C, &listing(Some(&sealed))), (Some("general".into()), true));
        // Served for another channel (the host swapping names): it does not open there.
        assert_eq!(me.listed_channel_name("srv", D, &listing(Some(&sealed))), (Some("old name".into()), false));
        // Once bound, the legacy name is never shown for it again (an older app's rename, or a
        // host dropping the bound one).
        assert_eq!(me.listed_channel_name("srv", C, &listing(None)), (None, false));
        // Older than the newest seen: refused. Far ahead: refused.
        let raw = |at: i64| {
            let plain = postcard::to_stdvec(&ChannelNameV2 { v: 1, name: "rolled".into(), topic: None, by: "x".into(), at }).unwrap();
            B64.encode(aead::seal(&key, &name_aad("srv", C), &plain))
        };
        assert_eq!(me.listed_channel_name("srv", C, &listing(Some(&raw(at - 1)))), (None, false));
        assert_eq!(me.listed_channel_name("srv", C, &listing(Some(&raw(now_ms() as i64 + 3_600_000)))), (None, false));
        // A newer one is taken, and the floor persists.
        let (newer, _) = me.seal_channel_name(&key, "srv", C, "renamed", Some("topic"), "bob").unwrap();
        assert_eq!(me.listed_channel_name("srv", C, &listing(Some(&newer))), (Some("renamed".into()), true));
        let mut again = engine("me", "m1");
        assert_eq!(again.load_state(&me.export_state()), LoadOutcome::Restored);
        again.spaces.insert("srv".into(), key);
        assert_eq!(again.listed_channel_name("srv", C, &listing(Some(&sealed))), (None, false), "the older bound name after a restart");
        // A name that breaks the rules is not shown.
        let bad = postcard::to_stdvec(&ChannelNameV2 { v: 1, name: "a\u{202E}b".into(), topic: None, by: "x".into(), at: now_ms() as i64 + 1 }).unwrap();
        let bad = B64.encode(aead::seal(&key, &name_aad("srv", D), &bad));
        assert_eq!(me.listed_channel_name("srv", D, &listing(Some(&bad))), (Some("old name".into()), false));
    }

    #[test]
    fn delete_my_copy_forgets_keys_and_tells_the_cache() {
        let (mut me, _, _) = world();
        me.forget_channel_copy(C);
        assert!(!me.send_keys.contains_key("channel:3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b"));
        assert_eq!(me.take_channel_wipes(), [C.to_string()]);
        // It is the user's copy that goes, not a deletion: the channel may be listed again.
        assert!(!me.channel_wiped(C));
    }

    #[test]
    fn statements_and_names_survive_a_round_trip_and_bad_bytes_read_as_empty() {
        let mut c = ChanOps::default();
        c.statements.accepted.insert("s|channel-delete|c".into(), Accepted { seq: 9, body: link::channel_delete_body(9) });
        c.statements.wiped.insert("c".into(), "s".into());
        c.statements.pending_wipes.push("c".into());
        c.names.insert("c".into(), 77);
        let back = ChanOps::import(Some(&c.export_statements()), Some(&c.export_names()));
        assert_eq!(back.statements, c.statements);
        assert_eq!(back.names, c.names);
        let empty = ChanOps::import(Some(b"\xff\xff\xff"), None);
        assert!(empty.statements.accepted.is_empty() && empty.names.is_empty());
    }

    #[test]
    fn channel_names_follow_the_skwod_name_rules() {
        assert_eq!(checked_channel_name("  general  ").unwrap(), "general");
        for bad in ["", "   ", "a\u{202E}b", "line\nbreak", &"x".repeat(101)] {
            assert!(checked_channel_name(bad).is_err(), "{bad:?}");
        }
    }
}
