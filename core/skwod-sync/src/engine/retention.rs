//! 0.58: message retention set by the skwod's owner (docs/RETENTION.md).
//!
//! **The policy is an owner statement** (`kind: "retention"`, `object: ""`, body
//! `{"max_age_ms":N}`, N one of [`link::RETENTION_CHOICES_MS`]; 0 is Off). It counts only if it
//! is signed by a device this device trusts as the PINNED owner's (the rule channel-delete
//! statements and member approvals use), has a `seq` above any accepted for the skwod, and is not
//! dated more than 10 minutes ahead. The accepted one is kept in section `0xA8`
//! (`StatementsState.accepted`, key `"<server>|retention|"`), so the host can withhold a newer
//! policy but never bring back an older one, nor drop the one in force: a device keeps obeying
//! the newest it accepted until a newer one says otherwise.
//!
//! **What it deletes here** is decided by the application's cache from when IT first stored each
//! row (`first_seen_at`), never by the host's `created_at` (invariant 8: the host alone deletes
//! nothing this device holds). The host's `created_at` is used only to refuse STORING a row that
//! arrives already past the period, which is no more than the host withholding it.
//!
//! **Which channels**: only channels this device has CONFIRMED in that skwod
//! (`guard.channel_servers`), never the host's listing, so a host cannot file another skwod's
//! channel under a shorter policy. (Channels only read and never confirmed here, the feed for a
//! member who never posted, are not purged on that device: a known gap, see `SECURITY.md`.)

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use skwod_crypto::link::{self, OwnerStatement};

use super::chanops::Accepted;
use super::{enc, now_ms, Engine, EngineError};
use crate::client::ClientError;

/// Op name of the device proof a retention change carries.
pub const RETENTION_OP: &str = "retention-policy";
/// A statement dated further ahead than this is refused.
const SKEW_MS: i64 = 10 * 60 * 1000;
/// A skwod's policy is fetched at most this often unless asked explicitly.
const SYNC_GAP_MS: i64 = 30_000;
/// Changes kept for the application, at most.
const MAX_CHANGES: usize = 256;

/// The checked policy of a skwod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// 0 = Off.
    pub max_age_ms: i64,
    /// The owner's clock when it was set (0 if only the stored floor is known: not fetched since
    /// launch).
    pub set_at: i64,
    /// The owner's device that signed it ("" when not known, as for `set_at`).
    pub set_by_device: String,
}

/// A policy change this device accepted (for a system row in each of the skwod's channels).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionChange {
    pub server_id: String,
    /// The owner who set it (the pinned owner).
    pub owner_id: String,
    pub max_age_ms: i64,
    /// The owner's clock (the time the row is dated).
    pub at: i64,
}

/// Memory-only retention state (the accepted statements persist in `0xA8`).
#[derive(Default)]
pub struct RetentionMemory {
    /// Server → (set_at, device) of the accepted statement, as last fetched.
    meta: BTreeMap<String, (i64, String)>,
    /// Server → when its policy was last fetched.
    synced_at: BTreeMap<String, i64>,
    /// Accepted changes the application has not taken.
    changes: Vec<RetentionChange>,
}

fn key(server_id: &str) -> String {
    format!("{server_id}|{}|", link::STATEMENT_RETENTION)
}

impl Engine {
    /// The policy in force for `server_id` on this device (the newest accepted), if any.
    pub fn retention_in_force(&self, server_id: &str) -> Option<RetentionPolicy> {
        let a = self.chanops.statements.accepted.get(&key(server_id))?;
        let max_age_ms = link::parse_retention_body(&a.body)?;
        let (set_at, set_by_device) = self.chanops.retention.meta.get(server_id).cloned().unwrap_or_default();
        Some(RetentionPolicy { max_age_ms, set_at, set_by_device })
    }

    /// The retention period (ms, > 0) that applies to `channel_id` here: only a channel this
    /// device has CONFIRMED in a skwod with a policy in force (`guard.channel_servers`). The
    /// host's listing is never enough: a host that lists another skwod's channel under one with
    /// a shorter policy must not make this device delete anything of it.
    pub fn retention_for_channel(&self, channel_id: &str) -> Option<i64> {
        let server = self.guard.channel_servers.get(channel_id)?;
        self.retention_in_force(server).map(|p| p.max_age_ms).filter(|n| *n > 0)
    }

    /// The channels this device has CONFIRMED in `server_id` (never the host's listing).
    pub fn confirmed_channels_of(&self, server_id: &str) -> Vec<String> {
        self.guard.channel_servers.iter().filter(|(_, s)| s.as_str() == server_id).map(|(c, _)| c.clone()).collect()
    }

    /// The policy changes accepted since the last call, oldest first.
    pub fn take_retention_changes(&mut self) -> Vec<RetentionChange> {
        std::mem::take(&mut self.chanops.retention.changes)
    }

    /// Check one retention statement as served for `server_id`, all but its signer: `Some` only
    /// for a well-formed, canonical `retention` statement of that skwod, not dated ahead.
    fn checked_retention(server_id: &str, v: &serde_json::Value) -> Option<(OwnerStatement, Vec<u8>)> {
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
        if st.server_id != server_id || st.kind != link::STATEMENT_RETENTION || !st.object.is_empty() || !st.well_formed() {
            return None;
        }
        link::parse_retention_body(&st.body)?;
        if st.at > now_ms() as i64 + SKEW_MS {
            return None;
        }
        Some((st, sig))
    }

    /// Act on the statement as served (`row`, or null) for `server_id`. Returns whether it named
    /// an owner device this device does not know (the caller may refresh the owner's devices and
    /// call again).
    pub(super) fn apply_retention_statement(&mut self, server_id: &str, row: &serde_json::Value) -> bool {
        let Some(owner) = self.trusted_owner(server_id).cloned() else { return false };
        let Some((st, sig)) = Self::checked_retention(server_id, row) else { return false };
        let Some(identity) = self.approver_identity(&owner, &st.device_id) else { return true };
        if !self.pq_statement_ok(&st, &identity, &sig, row) {
            return false;
        }
        let k = key(server_id);
        match self.chanops.statements.accepted.get(&k) {
            // The one in force, served again: only its details are noted.
            Some(a) if a.seq == st.seq && a.body == st.body => {
                self.chanops.retention.meta.insert(server_id.to_string(), (st.at, st.device_id.clone()));
                return false;
            }
            // Older, or the same seq with another body: refused (rollback).
            Some(a) if a.seq >= st.seq => return false,
            _ => {}
        }
        let before = self.chanops.statements.accepted.get(&k).and_then(|a| link::parse_retention_body(&a.body));
        let max_age_ms = link::parse_retention_body(&st.body).unwrap_or(0);
        self.chanops.statements.accepted.insert(k, Accepted { seq: st.seq, body: st.body.clone() });
        self.chanops.retention.meta.insert(server_id.to_string(), (st.at, st.device_id.clone()));
        // A row in the channels says so — when it changed what this device does (a first
        // statement saying Off changes nothing).
        if before.unwrap_or(0) != max_age_ms {
            let changes = &mut self.chanops.retention.changes;
            changes.push(RetentionChange { server_id: server_id.to_string(), owner_id: owner, max_age_ms, at: st.at });
            let excess = changes.len().saturating_sub(MAX_CHANGES);
            changes.drain(..excess);
        }
        false
    }

    /// Fetch and check `server_id`'s retention statement. `force`: now, whatever the last fetch
    /// (the host's `retention_changed`, the settings screen, launch); else at most every 30
    /// seconds. Returns the policy in force here afterwards. An older host (404) has none to
    /// serve; whatever this device accepted before stays in force.
    pub async fn sync_retention(&mut self, server_id: &str, force: bool) -> Result<Option<RetentionPolicy>, EngineError> {
        let now = now_ms() as i64;
        if !force && self.chanops.retention.synced_at.get(server_id).is_some_and(|t| now - t < SYNC_GAP_MS) {
            return Ok(self.retention_in_force(server_id));
        }
        self.chanops.retention.synced_at.insert(server_id.to_string(), now);
        let resp = match self.api.get(&format!("/api/servers/{}/retention", enc(server_id))).await {
            Ok(v) => v,
            Err(ClientError::Status { status: 404, .. }) => return Ok(self.retention_in_force(server_id)),
            Err(e) => return Err(e.into()),
        };
        let row = &resp["statement"];
        if !row.is_null() {
            self.reconfirm_owner(server_id).await;
            if self.apply_retention_statement(server_id, row) {
                if let Some(owner) = self.trusted_owner(server_id).cloned() {
                    let _ = self.refresh_devices_of(&owner).await;
                    self.apply_retention_statement(server_id, row);
                }
            }
        }
        Ok(self.retention_in_force(server_id))
    }

    /// Set `server_id`'s retention (the skwod's owner only; refused here for anyone else, for a
    /// period not on the list, and on a host without retention). Signs the statement and the
    /// `retention-policy` op over it, then sends it; the policy is in force here at once.
    pub async fn set_retention_policy(&mut self, server_id: &str, max_age_ms: i64) -> Result<RetentionPolicy, EngineError> {
        if !link::RETENTION_CHOICES_MS.contains(&max_age_ms) {
            return Err(EngineError::Protocol("retention must be Off, 1 day, 7, 30 or 90 days, or 1 year"));
        }
        let local = self.local()?;
        self.reconfirm_owner(server_id).await;
        if self.trusted_owner(server_id) != Some(&local.user_id) {
            return Err(EngineError::Protocol("only the skwod's owner can set message retention"));
        }
        // Read what the host holds first: a host from before 0.58 has no route (it would store
        // nothing and nobody's copy would go), and a newer statement set from another of our
        // devices must be seen so our seq goes above it.
        match self.api.get(&format!("/api/servers/{}/retention", enc(server_id))).await {
            Ok(v) => {
                if !v["statement"].is_null() {
                    self.apply_retention_statement(server_id, &v["statement"]);
                }
            }
            Err(ClientError::Status { status: 404, .. }) => return Err(EngineError::Protocol("update this skwod's server to set message retention")),
            Err(e) => return Err(e.into()),
        }
        self.ensure_bound().await?;
        let now = now_ms() as i64;
        let seq = (now as u64).max(self.chanops.statements.accepted.get(&key(server_id)).map_or(0, |a| a.seq.saturating_add(1)));
        let st = OwnerStatement {
            v: link::OWNER_STATEMENT_V1,
            kind: link::STATEMENT_RETENTION.into(),
            server_id: server_id.to_string(),
            object: String::new(),
            body: link::retention_body(max_age_ms),
            seq,
            at: now,
            device_id: local.device_id.clone(),
        };
        let sig = self.store.sign_owner_statement(&st)?;
        let proof = self.device_proof(RETENTION_OP, server_id, &st.message())?;
        let mut row = serde_json::json!({
            "v": st.v, "kind": st.kind, "server_id": st.server_id, "object": st.object, "body": st.body,
            "seq": st.seq, "at": st.at, "device_id": st.device_id, "signature": B64.encode(&sig),
        });
        if let Some(pq) = self.pq_cosign_b64(&st.message()) {
            row["pq_signature"] = serde_json::Value::String(pq);
        }
        self.api.signed(reqwest::Method::PUT, &format!("/api/servers/{}/retention", enc(server_id)), Some(serde_json::json!({ "statement": row })), &proof).await?;
        // Taken through the same checks as any statement (we are a trusted device of ourselves).
        self.apply_retention_statement(server_id, &row);
        Ok(self.retention_in_force(server_id).unwrap_or(RetentionPolicy { max_age_ms, set_at: now, set_by_device: local.device_id }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::LoadOutcome;
    use crate::client::ApiClient;
    use skwod_crypto::{DeviceAddress, SignalStore};

    const DAY: i64 = 24 * 60 * 60 * 1000;
    const C: &str = "3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b";
    const D: &str = "0b5c6e2a-1f3d-4c8e-9a7b-2d4f6e8a0c1e";

    fn engine(user: &str, device: &str) -> Engine {
        let mut e = Engine::new(ApiClient::new("http://localhost".to_string()));
        e.user_id = Some(user.to_string());
        e.device_id = Some(device.to_string());
        e
    }

    fn pin(e: &mut Engine, user: &str, device: &str, identity: &[u8]) {
        let c = e.contacts.entry(user.to_string()).or_default();
        c.vouched.insert(device.to_string(), identity.to_vec());
        c.live.insert(device.to_string());
        e.store.accept_identity(&DeviceAddress::new(user, device), identity).unwrap();
        e.take_security_notices();
    }

    fn row(signer: &SignalStore, server: &str, device: &str, max_age: i64, seq: u64, at: i64) -> serde_json::Value {
        let st = OwnerStatement {
            v: link::OWNER_STATEMENT_V1,
            kind: link::STATEMENT_RETENTION.into(),
            server_id: server.into(),
            object: String::new(),
            body: link::retention_body(max_age),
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

    fn world() -> (Engine, SignalStore, SignalStore) {
        let mut me = engine("me", "m1");
        let (owner, bob) = (SignalStore::generate(), SignalStore::generate());
        pin(&mut me, "owner", "o1", &owner.identity_key());
        pin(&mut me, "bob", "b1", &bob.identity_key());
        me.pin_owner("srv", "owner", super::super::trust::OwnerSource::Invite);
        assert!(me.confirm_channel(C, "srv"));
        assert!(me.bind_channel(D, "srv"));
        (me, owner, bob)
    }

    #[test]
    fn only_the_pinned_owners_newest_statement_sets_the_policy() {
        let (mut me, owner, bob) = world();
        let now = now_ms() as i64;
        let stranger = SignalStore::generate();
        let mut other_kind = row(&owner, "srv", "o1", 30 * DAY, 10, now);
        other_kind["kind"] = "channel-delete".into();
        let mut with_object = row(&owner, "srv", "o1", 30 * DAY, 10, now);
        with_object["object"] = C.into();
        let mut bad_body = row(&owner, "srv", "o1", 30 * DAY, 10, now);
        bad_body["body"] = link::retention_body(2 * DAY).into();
        for refused in [
            row(&stranger, "srv", "o1", 30 * DAY, 10, now),          // not the owner device's key
            row(&bob, "srv", "b1", 30 * DAY, 10, now),               // a member
            row(&owner, "other", "o1", 30 * DAY, 10, now),           // another skwod
            row(&owner, "srv", "o1", 30 * DAY, 10, now + 3_600_000), // post-dated
            other_kind,
            with_object,
            bad_body, // the signature no longer matches either
        ] {
            me.apply_retention_statement("srv", &refused);
            assert_eq!(me.retention_in_force("srv"), None, "{refused}");
        }
        // An owner device we have not met asks for a refresh.
        assert!(me.apply_retention_statement("srv", &row(&owner, "srv", "o-new", 30 * DAY, 10, now)));
        assert!(me.take_retention_changes().is_empty());

        // The owner's: in force, and the channels are told.
        me.apply_retention_statement("srv", &row(&owner, "srv", "o1", 30 * DAY, 10, now));
        assert_eq!(me.retention_in_force("srv").map(|p| (p.max_age_ms, p.set_at, p.set_by_device)), Some((30 * DAY, now, "o1".into())));
        let changes = me.take_retention_changes();
        assert_eq!(changes, [RetentionChange { server_id: "srv".into(), owner_id: "owner".into(), max_age_ms: 30 * DAY, at: now }]);
        // Served again: nothing new to say.
        me.apply_retention_statement("srv", &row(&owner, "srv", "o1", 30 * DAY, 10, now));
        assert!(me.take_retention_changes().is_empty());
        // Rolled back (lower seq, or the same seq with another body): refused.
        me.apply_retention_statement("srv", &row(&owner, "srv", "o1", 0, 9, now));
        me.apply_retention_statement("srv", &row(&owner, "srv", "o1", DAY, 10, now));
        assert_eq!(me.retention_in_force("srv").unwrap().max_age_ms, 30 * DAY);

        // Only channels confirmed in that skwod get the period; a channel only LISTED here does
        // not, nor one confirmed in another skwod.
        assert_eq!(me.retention_for_channel(C), Some(30 * DAY));
        assert_eq!(me.retention_for_channel(D), None, "only listed here");
        assert_eq!(me.confirmed_channels_of("srv"), [C.to_string()]);

        // Survives a restart (the floor and the policy); the details come back with a fetch.
        let mut again = engine("me", "m1");
        assert_eq!(again.load_state(&me.export_state()), LoadOutcome::Restored);
        assert_eq!(again.retention_in_force("srv").map(|p| p.max_age_ms), Some(30 * DAY));
        again.apply_retention_statement("srv", &row(&owner, "srv", "o1", 0, 9, now));
        assert_eq!(again.retention_in_force("srv").unwrap().max_age_ms, 30 * DAY, "an older one after a restart");

        // Newer, Off: in force (and said).
        me.apply_retention_statement("srv", &row(&owner, "srv", "o1", 0, 11, now));
        assert_eq!(me.retention_in_force("srv").unwrap().max_age_ms, 0);
        assert_eq!(me.retention_for_channel(C), None);
        assert_eq!(me.take_retention_changes().len(), 1);
        let _ = D;

        // Without a trusted owner pin nothing counts.
        let mut lost = engine("me", "m1");
        pin(&mut lost, "owner", "o1", &owner.identity_key());
        lost.apply_retention_statement("srv", &row(&owner, "srv", "o1", DAY, 12, now));
        assert_eq!(lost.retention_in_force("srv"), None);
    }

    /// The host lists channel X (confirmed here in skwod A, no policy) under skwod B, whose
    /// owner set 1 day: B's policy must not reach X — not by listing, not by a re-listing.
    #[test]
    fn a_host_listing_never_puts_another_skwods_channel_under_a_policy() {
        let (mut me, owner, _) = world();
        let x = "9d0c4a1b-7e2f-4b3a-8c5d-6e7f8a9b0c1d";
        assert!(me.confirm_channel(x, "skwod-a"));
        me.apply_retention_statement("srv", &row(&owner, "srv", "o1", DAY, 10, now_ms() as i64));
        assert_eq!(me.retention_for_channel(C), Some(DAY));
        // The host's listing says X is in "srv".
        assert!(!me.bind_channel(x, "srv") || me.channel_bound_to(x, "skwod-a"));
        assert_eq!(me.retention_for_channel(x), None);
        assert!(!me.confirmed_channels_of("srv").contains(&x.to_string()));
        // A channel only listed under "srv" (never confirmed anywhere) is not purged either.
        let y = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
        assert!(me.bind_channel(y, "srv"));
        assert_eq!(me.retention_for_channel(y), None);
        assert!(!me.confirmed_channels_of("srv").contains(&y.to_string()));
    }

    #[test]
    fn a_first_statement_saying_off_writes_no_row() {
        let (mut me, owner, _) = world();
        me.apply_retention_statement("srv", &row(&owner, "srv", "o1", 0, 5, now_ms() as i64));
        assert_eq!(me.retention_in_force("srv").unwrap().max_age_ms, 0);
        assert!(me.take_retention_changes().is_empty());
    }
}
