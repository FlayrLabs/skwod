//! Who the engine trusts with keys — decided on this device, never by the server's lists.
//!
//! Two layers, both persisted in the engine state:
//!
//! 1. **Contact devices** ([`ContactTrust`]). The first time a user is seen, the devices the
//!    directory lists for them are pinned (trust on first use of the *account*). From then on a
//!    device counts only if a **link signature** chains it back to a pinned device — the same
//!    signatures an account's own devices verify for each other. Traffic goes to, and is accepted
//!    from, chain-verified devices only; a listed device with no valid chain is *held* and
//!    reported. Verification ("safety number") is per account, over the sorted device-identity
//!    set: when a verified contact's set changes, or a device of theirs is unvouched, every send
//!    to them is blocked until the user checks again.
//!
//! 2. **Server rosters** ([`Roster`]). For each server, the users this device accepts as members.
//!    The first look at a server takes the listed members as the baseline; after that, a user the
//!    server lists is only accepted with a **member approval** signed by the device of someone
//!    already accepted there (or the pinned owner). Keys for a channel go to a newly accepted
//!    user or a newly linked device only once a visible "joined (approved by …)" / "added a
//!    device" event has been written into that channel. A user the server merely inserts stays
//!    held and flagged.
//!
//! This is the interim for ADR-012 (docs/DECISIONS.md): a member-signed membership log replaces
//! [`Roster`] and the approval records without changing the callers ([`Engine::admit`]).

use super::instance_pq;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use skwod_crypto::DeviceAddress;

use super::{enc, now_ms, Engine, EngineError, SecurityNotice, MAX_SERVER_ARRAY};

/// Inbound payloads from not-yet-verified contact devices kept until the user decides.
pub(super) const MAX_HELD_INBOUND: usize = 200;
pub(super) const MAX_HELD_PER_USER: usize = 50;
/// …and by size (review 0.54 M3): all of it lives in the engine state, which is written on
/// every save, so a held contact (or the host, replaying for one) must not be able to grow it
/// without limit. The oldest goes first.
pub(super) const MAX_HELD_BYTES: usize = 2 * 1024 * 1024;
pub(super) const MAX_HELD_BYTES_PER_USER: usize = 512 * 1024;
/// How far in the future an approval may be dated (clock skew).
const APPROVAL_SKEW_MS: i64 = 10 * 60 * 1000;
/// Build 83: how many of the members who let us in are asked for (and may give) the skwod's key.
const MAX_APPROVERS_ASKED: usize = 4;

/// What this device knows about one other account's devices.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct ContactTrust {
    /// Every device identity ever accepted for this user (device id → identity key): pinned at
    /// first sight, or vouched for by a link signature from a device already in here. Devices that
    /// were later removed stay on record (so the same device id can never be re-pointed at
    /// another key) but they are RETIRED: an entry that is not in `live` was seen removed, and
    /// from then on it neither vouches for a new device nor comes back by being listed again
    /// (`Engine::update_contact`).
    pub vouched: BTreeMap<String, Vec<u8>>,
    /// Accepted devices the directory currently lists — the only ones traffic goes to or is
    /// accepted from.
    pub live: BTreeSet<String>,
    /// Listed devices with no valid chain (device id → identity key). Held.
    pub unvouched: BTreeMap<String, Vec<u8>>,
    /// The device-identity set (sorted) the user verified the account safety number for.
    pub verified: Option<Vec<Vec<u8>>>,
}

impl ContactTrust {
    /// What "Accept" would take on: a fingerprint (hex SHA-256) of the live devices with their
    /// keys and of every listed device nobody vouched for, with its key (audit L2). The banner
    /// shows the state this is computed from; accepting names it, so a tap accepts exactly what
    /// was on screen — never a device the server listed in between.
    #[cfg(test)]
    pub fn accept_fingerprint(&self) -> String {
        self.accept_fingerprint_over(&self.unvouched)
    }

    /// [`Self::accept_fingerprint`] with `held` in place of every unvouched device (build 55:
    /// the ones the user did not block — a blocked key is never part of what Accept takes on).
    pub fn accept_fingerprint_over(&self, held: &BTreeMap<String, Vec<u8>>) -> String {
        use sha2::{Digest, Sha256};
        let mut parts: Vec<&[u8]> = vec![b"skwod-accept-v1"];
        let live: Vec<(&String, &Vec<u8>)> = self.live.iter().filter_map(|d| self.vouched.get(d).map(|k| (d, k))).collect();
        let count = (live.len() as u32).to_be_bytes();
        parts.push(&count);
        for (d, k) in &live {
            parts.push(d.as_bytes());
            parts.push(k);
        }
        for (d, k) in held {
            parts.push(d.as_bytes());
            parts.push(k);
        }
        hex::encode(Sha256::digest(skwod_crypto::link::op_payload(&parts)))
    }

    /// Sorted identity keys of the live devices: what the account safety number covers.
    pub fn live_identities(&self) -> Vec<Vec<u8>> {
        let mut keys: Vec<Vec<u8>> = self.live.iter().filter_map(|d| self.vouched.get(d).cloned()).collect();
        keys.sort();
        keys
    }

    /// A verified contact whose device set is no longer the one that was verified, or who has a
    /// device nobody vouched for: nothing is sent until the user verifies again.
    #[cfg(test)]
    pub fn blocked(&self) -> bool {
        self.blocked_unless(None)
    }

    /// [`Self::blocked`], not counting listed keys the user BLOCKED (`rejected`, build 55): a
    /// key the user refused is not theirs to this user, and must not hold — or un-verify — the
    /// contact forever.
    pub fn blocked_unless(&self, rejected: Option<&BTreeMap<Vec<u8>, i64>>) -> bool {
        match &self.verified {
            Some(set) => set != &self.live_identities() || self.unvouched.values().any(|k| !rejected.is_some_and(|r| r.contains_key(k))),
            None => false,
        }
    }

    #[cfg(test)]
    pub fn is_verified(&self) -> bool {
        self.verified.is_some() && !self.blocked()
    }
}

/// One directory row.
pub(super) struct DirRow {
    pub device: String,
    pub identity: Vec<u8>,
    pub link: Option<(String, Vec<u8>)>,
}

/// The users this device accepts as members of one server.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Roster {
    pub members: BTreeSet<String>,
    /// Per scope (`channel:<id>`): devices whose arrival has been shown there and that may
    /// therefore hold our key for it.
    pub cleared: BTreeMap<String, BTreeSet<DeviceAddress>>,
    /// When we saw a user removed (unix ms). An approval must be newer to re-admit them.
    pub removed_at: BTreeMap<String, i64>,
    /// Listed users with no acceptable approval, already flagged.
    pub held: BTreeSet<String>,
    /// Who approved whom (member → approver), for the "approved by" line.
    pub approved_by: BTreeMap<String, String>,
}

/// A membership event the UI must show as a persistent row in `scope`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemEvent {
    /// - `"member_joined"`: `user_id` joined (approved by `by_user_id`, when known).
    /// - `"device_added"`: `user_id` linked device `device_id`.
    /// - `"member_held"`: the server lists `user_id` but nobody we trust approved them. They get
    ///   no keys until someone does (`Engine::approve_member`).
    pub kind: String,
    /// `"channel:<id>"`.
    pub scope: String,
    pub user_id: String,
    pub device_id: String,
    pub by_user_id: Option<String>,
    pub at_ms: u64,
}

/// Writes a [`SystemEvent`] where the user will see it (the message cache); `true` once it is
/// durably there. Installed by the application; keys follow the event, never precede it.
pub type EventSink = Box<dyn Fn(&SystemEvent) -> bool + Send + Sync>;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct HeldInbound {
    pub sender: DeviceAddress,
    pub plaintext: Vec<u8>,
    pub received_at: i64,
}

/// Where a pinned server owner came from. A pin WITHOUT a recorded source — every pin written
/// before sources existed (build 42, a restored key backup) — is `legacy-unknown`: it authorizes
/// nothing and is never passed on until it is re-confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum OwnerSource {
    /// We created the space on this device.
    Created,
    /// The host named by the join we made (invite accept).
    Invite,
    /// A verified sibling device of our own account told us (`OwnerPins`).
    Sibling,
    /// A legacy pin re-confirmed by an attestation signed with the pinned instance key.
    InstanceSigned,
}

/// Engine state added after build 42. Serialized AFTER the original `EngineState` (postcard is
/// not self-describing, so that struct can never grow), behind a version byte.
#[derive(Default, Serialize, Deserialize)]
pub(super) struct EngineExt {
    pub contacts: BTreeMap<String, ContactTrust>,
    pub rosters: BTreeMap<String, Roster>,
    pub events: Vec<SystemEvent>,
    pub held_inbound: Vec<HeldInbound>,
    /// Received distribution ids, oldest first (eviction order for `recv_keys`).
    pub recv_order: VecDeque<String>,
    /// Provenance of each owner pin (server id → source). No entry = `legacy-unknown`.
    pub owner_sources: BTreeMap<String, OwnerSource>,
}

pub(super) const EXT_VERSION: u8 = 1;

impl Engine {
    fn notice(&mut self, kind: &str, user_id: &str, device_id: &str, was_verified: bool) {
        self.notices.push(SecurityNotice {
            kind: kind.into(),
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
            at_ms: now_ms(),
            was_verified,
        });
    }

    // ---- contact devices ----

    /// Fold one directory listing of `user`'s devices into what we trust about them.
    pub(super) fn update_contact(&mut self, user: &str, rows: &[DirRow]) {
        // Nothing was ever pinned for them: never seen, or seen only while the directory listed no
        // device at all (an account made a moment before its first device registered). `vouched`
        // only ever grows, so this is never true again once one key was accepted; and a user with
        // a key blocked here, or a device that said it was removed, is never new.
        let first = match self.contacts.get(user) {
            None => true,
            Some(c) => {
                c.vouched.is_empty()
                    && c.unvouched.is_empty()
                    && c.verified.is_none()
                    && !self.keyhold.rejected.contains_key(user)
                    && !self.acct.contact_tombstones.contains_key(user)
            }
        };
        let was_held = self.contact_held(user);
        let held_before = self.held_devices(user);
        let mut c = self.contacts.remove(user).unwrap_or_default();
        let was_blocked = c.blocked_unless(self.keyhold.rejected.get(user));
        if first {
            // First sight of this account: pin what the directory lists (trust on first use) —
            // except a key one of our own devices already blocked (review 0.54 L1): that one is
            // listed unvouched, and the waiting Block applies to it below.
            let sibling_blocked = self.pending_blocked_keys(user);
            for r in rows.iter().filter(|r| !sibling_blocked.contains(&r.identity)) {
                c.vouched.insert(r.device.clone(), r.identity.clone());
            }
            // Carry over the per-device "verified" marks of build 42 — only if every listed
            // device had one; a partly verified account must be verified again as a whole.
            let all_verified = !rows.is_empty()
                && rows.iter().all(|r| self.store.known_identity(&DeviceAddress::new(user, r.device.as_str())).is_some_and(|(k, v)| v && k == r.identity));
            if all_verified {
                let mut set: Vec<Vec<u8>> = rows.iter().map(|r| r.identity.clone()).collect();
                set.sort();
                c.verified = Some(set);
            }
        }
        // Who may vouch (M5). Only a device that is one of theirs NOW: one this very listing
        // names and this pass has accepted (`live`, below). A device that is absent from the
        // listing is treated exactly like one we were told was removed — it vouches for
        // nobody, in the listing where it first goes missing as much as in any later one.
        // Otherwise whoever holds a discarded device's key (a thief, or the old phone's next
        // owner) needs only the server's help to add devices to the account: the server drops
        // the old row and lists a new one "linked by" it, in one listing. The cost is to an
        // honest replacement seen late: "old phone links the new one and is then removed",
        // observed only after the removal, leaves the new phone HELD (flagged as unvouched)
        // until another of the contact's live devices links it or the user verifies the
        // contact again. A removal the contact's own devices told us about
        // (`contact_tombstones`) retires the key at once, whatever the server goes on listing.
        // (`was_live` still decides whether an already-accepted device stays accepted.)
        let was_live: BTreeSet<String> = if first { rows.iter().map(|r| r.device.clone()).collect() } else { c.live.clone() };
        let removed_by_owner = |identity: &Vec<u8>| self.acct.contact_tombstones.get(user).is_some_and(|set| set.contains(identity));
        let mut live = BTreeSet::new();
        let mut newly = Vec::new();
        loop {
            let mut progressed = false;
            for r in rows {
                if live.contains(&r.device) {
                    continue;
                }
                match c.vouched.get(&r.device) {
                    // Still listed since we last looked — or a self-erased device restored
                    // under its own row, which the server's record corroborates.
                    Some(k) if k == &r.identity && !removed_by_owner(&r.identity) && (was_live.contains(&r.device) || self.may_readmit_contact_identity(user, &r.identity)) => {
                        live.insert(r.device.clone());
                        progressed = true;
                    }
                    // A device we saw removed, listed again: not accepted on the server's
                    // word. It is held and flagged like any other unvouched device.
                    Some(k) if k == &r.identity => {}
                    // A device id we accepted under another identity key: not that device.
                    Some(_) => {}
                    None => {
                        let Some((linker, sig)) = &r.link else {
                            // No link, but an identity key we already accepted for this user
                            // under another device row — AND that device told us it was
                            // erasing itself: the same device, restored. (A device its owner
                            // REMOVED never said so; its key coming back is not accepted — it
                            // stays unvouched and is flagged.)
                            if c.vouched.values().any(|k| k == &r.identity) && self.may_readmit_contact_identity(user, &r.identity) {
                                c.vouched.insert(r.device.clone(), r.identity.clone());
                                live.insert(r.device.clone());
                                newly.push(r.device.clone());
                                progressed = true;
                            }
                            continue;
                        };
                        let Some(linker_identity) = c.vouched.get(linker) else { continue };
                        if !live.contains(linker) || removed_by_owner(linker_identity) {
                            continue; // a device that is gone (or retired) vouches for nobody
                        }
                        // Both halves once the linker's PQ key is anchored (no EC-only link from it).
                        let ec_ok = skwod_crypto::link::verify_link(linker_identity, user, &r.identity, sig);
                        let pq_sig = self.pq.listed_link_pq.get(&r.identity).cloned();
                        if self.pq_link_accepts(ec_ok, linker_identity, &skwod_crypto::link::link_message(user, &r.identity), pq_sig.as_deref()) {
                            c.vouched.insert(r.device.clone(), r.identity.clone());
                            live.insert(r.device.clone());
                            newly.push(r.device.clone());
                            progressed = true;
                        }
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        let unvouched: BTreeMap<String, Vec<u8>> =
            rows.iter().filter(|r| !live.contains(&r.device)).map(|r| (r.device.clone(), r.identity.clone())).collect();
        let fresh_unvouched: Vec<String> = unvouched.keys().filter(|d| !c.unvouched.contains_key(*d)).cloned().collect();
        // What is held from an unvouched device was read under the key listed for it THEN. If
        // that key is no longer the one listed (changed, or the device is gone or accepted
        // through a link), the held text is not that device's to have delivered later.
        let stale: Vec<String> = c.unvouched.iter().filter(|(d, k)| unvouched.get(*d) != Some(*k)).map(|(d, _)| d.clone()).collect();
        if !stale.is_empty() {
            self.held_inbound.retain(|h| !(h.sender.user_id == user && stale.contains(&h.sender.device_id)));
        }
        // Devices we accepted that the directory no longer lists: removed from the account.
        let departed: Vec<String> = c.live.iter().filter(|d| !live.contains(*d)).cloned().collect();
        c.live = live;
        c.unvouched = unvouched;
        let verified = c.verified.is_some();
        self.contacts.insert(user.to_string(), c);
        // A sibling's Block of a key that is listed here only now (review 0.54 L1): applied
        // before anything is said about that key.
        self.apply_pending_block(user);
        let blocked = self.contact_blocked(user);
        for device in departed {
            // Drop its receive keys, rotate what it held of ours, stop owing it anything.
            self.device_gone(&DeviceAddress::new(user, device));
        }
        for device in newly {
            self.notice("new_device", user, &device, false);
        }
        // Build 55: a new key while the contact is ALREADY on hold supersedes the previous one
        // quietly ONLY as a reinstall does: every key held before has left the listing (what it
        // sent was dropped above, as `stale`). If the held set GREW — a key held before is still
        // listed and another appeared — it is a new decision: said again (below), and the
        // banner's fingerprint changes, so an Accept drawn for the old set is refused.
        let held_after = self.held_devices(user);
        let superseded = was_held && !held_before.is_empty() && held_before.iter().all(|k| !held_after.contains(k));
        let grew = was_held && !superseded && held_after.iter().any(|k| !held_before.contains(k));
        if !was_held || grew {
            let rejected: Vec<String> = self.contacts.get(user).map_or_else(Vec::new, |c| {
                c.unvouched.iter().filter(|(_, k)| self.key_rejected(user, k)).map(|(d, _)| d.clone()).collect()
            });
            for device in fresh_unvouched.iter().filter(|d| !rejected.contains(*d)) {
                self.notice("unverified_contact_device", user, device, verified);
            }
        }
        // Review 0.54 L2: a held key quietly replaced by another is said again too (the
        // banner is redrawn, and a fingerprint drawn for the old key no longer matches), but
        // without a per-device notice or a second "message held" notification for the hold.
        if superseded && !held_after.is_empty() {
            self.notice("identity_changed", user, "", verified);
        }
        if grew {
            self.keyhold.notified.remove(user);
            self.notice("identity_changed", user, "", verified);
        }
        if !was_blocked && blocked {
            self.notice("identity_changed", user, "", true);
        } else if !was_held && self.contact_held(user) {
            // Build 55: an unverified contact's key change is held too, and said so the same way.
            self.notice("identity_changed", user, "", false);
        }
        if !self.contact_held(user) {
            // The hold ended (the new device went away, or was linked): the next one notifies.
            self.keyhold.notified.remove(user);
        }
        // An accept one of our other devices made for exactly this listing (build 55).
        self.apply_pending_accept(user);
        // A verification one of our other devices made for exactly these devices (build 49).
        self.apply_pending_verified(user);
    }

    /// Is `peer` a chain-verified, currently listed device of a contact?
    pub(super) fn contact_device_trusted(&self, peer: &DeviceAddress) -> bool {
        self.contacts.get(&peer.user_id).is_some_and(|c| c.live.contains(&peer.device_id) && c.vouched.contains_key(&peer.device_id))
    }

    /// The identity key we accept for a contact device, if it is trusted.
    pub(super) fn contact_identity(&self, peer: &DeviceAddress) -> Option<&Vec<u8>> {
        let c = self.contacts.get(&peer.user_id)?;
        c.live.contains(&peer.device_id).then(|| c.vouched.get(&peer.device_id)).flatten()
    }

    /// Sends to this user are blocked until the user verifies them again.
    pub(super) fn contact_blocked(&self, user_id: &str) -> bool {
        self.contacts.get(user_id).is_some_and(|c| c.blocked_unless(self.keyhold.rejected.get(user_id)))
    }

    /// Verified for exactly the devices they have now (a key the user blocked does not count).
    pub(super) fn contact_verified(&self, user_id: &str) -> bool {
        self.contacts.get(user_id).is_some_and(|c| c.verified.is_some() && !c.blocked_unless(self.keyhold.rejected.get(user_id)))
    }

    /// What the UI needs to explain where a contact stands, without sending anything:
    /// `(verified, sends_held, live devices, unvouched devices)`. `sends_held` is the state in
    /// which a direct message to them waits ("on hold", build 55: any key change nobody
    /// accepted, or a verified contact whose devices changed).
    pub fn contact_status(&self, user_id: &str) -> (bool, bool, u32, u32) {
        match self.contacts.get(user_id) {
            Some(c) => (self.contact_verified(user_id), self.contact_held(user_id), c.live.len() as u32, self.held_devices(user_id).len() as u32),
            None => (false, false, 0, 0),
        }
    }

    /// Whether `user_id` was verified when their devices changed (the mark is kept until the
    /// user verifies again or accepts).
    pub fn contact_was_verified(&self, user_id: &str) -> bool {
        self.contacts.get(user_id).is_some_and(|c| c.verified.is_some())
    }

    /// The fingerprint of the device set "Accept" would take on for `user_id`, as things stand
    /// here (`ContactTrust::accept_fingerprint`). Shown with the banner; passed back to
    /// [`Engine::accept_identity_change`].
    pub fn accept_fingerprint(&self, user_id: &str) -> String {
        self.held_fingerprint(user_id)
    }

    /// Keep an inbound payload from a device that is listed but not vouched for (build 55: a
    /// key change nobody accepted yet). Bounded by count and by bytes (per contact and in all,
    /// oldest first) and by age (`keyhold::MAX_HELD_AGE_MS`); never shown, never in a
    /// notification preview. `received_at` is the host's `created_at`, which is not trusted to
    /// be in the past: it is kept as no later than now, so a payload stamped in the future
    /// still ages out (review 0.54 M3).
    pub(super) fn hold_inbound(&mut self, sender: DeviceAddress, plaintext: &[u8], received_at: i64) {
        let received_at = received_at.min(now_ms() as i64);
        // The same payload from the same device is held once, however often it arrives.
        if self.held_inbound.iter().any(|h| h.sender == sender && h.plaintext == plaintext) {
            return;
        }
        self.prune_held();
        if now_ms() as i64 - received_at > super::keyhold::MAX_HELD_AGE_MS {
            return;
        }
        // Larger than a contact's whole budget: it could only be held by dropping everything
        // else of theirs, and then itself. Not held.
        if plaintext.len() > MAX_HELD_BYTES_PER_USER {
            return;
        }
        // A key the user blocked: dropped, not held.
        if self.contacts.get(&sender.user_id).and_then(|c| c.unvouched.get(&sender.device_id)).is_some_and(|k| self.key_rejected(&sender.user_id, k)) {
            return;
        }
        if super::Content::decode(plaintext).is_some_and(|c| super::keyhold::is_visible(&c)) {
            self.note_held_arrival(&sender.user_id);
        }
        let of_user = self.held_inbound.iter().filter(|h| h.sender.user_id == sender.user_id).count();
        if of_user >= MAX_HELD_PER_USER {
            if let Some(i) = self.held_inbound.iter().position(|h| h.sender.user_id == sender.user_id) {
                self.held_inbound.remove(i);
            }
        }
        if self.held_inbound.len() >= MAX_HELD_INBOUND {
            self.held_inbound.remove(0);
        }
        self.held_inbound.push(HeldInbound { sender, plaintext: plaintext.to_vec(), received_at });
        self.bound_held_bytes();
    }

    /// Drop the oldest held payloads until each contact's are within
    /// [`MAX_HELD_BYTES_PER_USER`] and all of them within [`MAX_HELD_BYTES`].
    pub(super) fn bound_held_bytes(&mut self) {
        let mut per_user: BTreeMap<&str, usize> = BTreeMap::new();
        let mut total = 0usize;
        // Newest first: what is kept is the newest that fits; the rest (older) goes.
        let mut keep = vec![false; self.held_inbound.len()];
        for (i, h) in self.held_inbound.iter().enumerate().rev() {
            let size = h.plaintext.len();
            let mine = per_user.entry(h.sender.user_id.as_str()).or_default();
            if *mine + size > MAX_HELD_BYTES_PER_USER || total + size > MAX_HELD_BYTES {
                // Nothing older of this contact (or, once the total is reached, of anyone) is kept.
                *mine = MAX_HELD_BYTES_PER_USER;
                if total + size > MAX_HELD_BYTES {
                    total = MAX_HELD_BYTES;
                }
                continue;
            }
            *mine += size;
            total += size;
            keep[i] = true;
        }
        let mut keep = keep.into_iter();
        self.held_inbound.retain(|_| keep.next().unwrap_or(false));
    }

    /// The user compared `displayed` — the safety number that was on their screen — with the
    /// contact and it matched: mark the account verified, but ONLY for the device set that number
    /// covers. The directory is read again and the number recomputed here; if it is no longer
    /// `displayed` (a device was added or removed, on either side, between showing the number
    /// and confirming it) nothing is marked and `IdentityChanged` is returned — the app shows
    /// the new number and the user compares again. Fails closed when the directory cannot be
    /// read: a verification is never recorded against a set we could not re-check.
    ///
    /// Refused while this device holds a post-quantum key, anchor or conflict for the contact:
    /// then only the post-quantum number (`verify_contact_v3`) verifies.
    pub async fn verify_contact(&mut self, user_id: &str, displayed: &str) -> Result<(), EngineError> {
        self.fetch_devices(user_id).await?;
        if self.pq_contact_has_keys(user_id) {
            return Err(EngineError::Protocol(super::pq::PQ_NUMBER_REQUIRED));
        }
        self.verify_contact_classical(user_id, displayed).await
    }

    /// The check behind [`Self::verify_contact`], also the first step of `verify_contact_v3`.
    pub(super) async fn verify_contact_classical(&mut self, user_id: &str, displayed: &str) -> Result<(), EngineError> {
        let peer = DeviceAddress::new(user_id, "");
        self.fetch_devices(user_id).await?;
        let (ours, theirs) = self.account_fingerprints(user_id).await?;
        let current = if ours <= theirs { format!("{ours}{theirs}") } else { format!("{theirs}{ours}") };
        if !skwod_crypto::link::same_safety_number(displayed, &current) {
            return Err(EngineError::IdentityChanged(user_id.to_string()));
        }
        // Build 55: the number covers their held keys too (it is the number on THEIR screen,
        // over the devices they have now), so a match is the user's decision about those keys:
        // they are taken on — exactly the ones the number covered — and what they sent is
        // delivered, as with Accept. A blocked key is not covered and stays blocked.
        let held = self.held_devices(user_id);
        if !held.is_empty() {
            let local = self.local()?;
            let fingerprint = self.held_fingerprint(user_id);
            let accepted = self.take_on_unvouched(user_id, &held);
            let at = now_ms() as i64;
            self.note_accept(user_id, at);
            self.release_held(&local, user_id).await;
            if !accepted.is_empty() {
                self.tell_siblings_decision(user_id, fingerprint, accepted, true, at).await;
            }
        }
        self.set_verified(&peer, true)
    }

    /// The two halves of the account safety number with `user_id`: `(ours, theirs)`.
    /// The EC identity keys a safety number covers: ours (siblings and this device), and the
    /// contact's live and held devices.
    pub(super) async fn safety_sets(&mut self, user_id: &str) -> Result<(Vec<Vec<u8>>, Vec<Vec<u8>>), EngineError> {
        let local = self.local()?;
        if user_id == local.user_id {
            return Err(EngineError::Protocol("no safety number with yourself"));
        }
        let _ = self.refresh_siblings(false).await;
        // The devices they have NOW (as their own screen counts them): an old list makes two
        // honest people's numbers differ. Offline, what is pinned is shown.
        let fresh = self.fetch_devices(user_id).await;
        if !self.contacts.contains_key(user_id) {
            fresh?;
        }
        // Their live devices and the keys held for a decision (build 55): the devices they have
        // now, as their own screen counts them. A key the user blocked is not part of it.
        let mut theirs = self.contacts.get(user_id).map(ContactTrust::live_identities).unwrap_or_default();
        theirs.extend(self.held_devices(user_id).into_iter().map(|(_, k)| k));
        theirs.sort();
        theirs.dedup();
        let mut ours: Vec<Vec<u8>> = self.siblings.values().cloned().collect();
        ours.push(self.store.identity_key());
        Ok((ours, theirs))
    }

    pub(super) async fn account_fingerprints(&mut self, user_id: &str) -> Result<(String, String), EngineError> {
        let (ours, theirs) = self.safety_sets(user_id).await?;
        let local = self.local()?;
        skwod_crypto::link::account_fingerprints(&local.user_id, &ours, user_id, &theirs).ok_or(EngineError::Protocol("that user has no verified device"))
    }

    /// `user_id`'s half of the account safety number WITHOUT trusting anything: `&self`, so it
    /// cannot pin. For an account this device already holds devices for, that is the pinned
    /// fingerprint (`true`). For one never seen, it is computed from what the directory lists
    /// right now and is only the server's claim (`false`) — fit to show, labelled as
    /// unverified, next to a stranger in a list. Listing people must never be what makes this
    /// device trust their keys: a server could get a ghost's keys pinned just by showing it.
    /// Pinning happens when the user acts (lets them in, messages them, verifies them).
    pub async fn peek_contact_fingerprint(&self, user_id: &str) -> Result<(String, bool), EngineError> {
        let local = self.local()?;
        if user_id == local.user_id {
            return Err(EngineError::Protocol("no safety number with yourself"));
        }
        let mut ours: Vec<Vec<u8>> = self.siblings.values().cloned().collect();
        ours.push(self.store.identity_key());
        let pinned = self.contacts.get(user_id).map(ContactTrust::live_identities).filter(|ids| !ids.is_empty());
        let (theirs, known) = match pinned {
            Some(ids) => (ids, true),
            None => {
                let v = self.api.get(&format!("/api/e2ee/users/{}/devices", enc(user_id))).await?;
                let ids: Vec<Vec<u8>> = v["devices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(MAX_SERVER_ARRAY)
                    .filter_map(|d| d["identity_key"].as_str().and_then(|k| B64.decode(k).ok()))
                    .collect();
                (ids, false)
            }
        };
        let (_, theirs) = skwod_crypto::link::account_fingerprints(&local.user_id, &ours, user_id, &theirs).ok_or(EngineError::Protocol("that user has no device"))?;
        Ok((theirs, known))
    }

    /// `user_id`'s half of the account safety number (see `SkwodClient::account_fingerprint`).
    pub async fn contact_fingerprint(&mut self, user_id: &str) -> Result<String, EngineError> {
        Ok(self.account_fingerprints(user_id).await?.1)
    }

    /// The payload of the safety-number QR code THIS device shows for `user_id` (directional:
    /// see `skwod_crypto::link::safety_qr_payload`).
    pub async fn safety_qr(&mut self, user_id: &str) -> Result<String, EngineError> {
        let (ours, theirs) = self.account_fingerprints(user_id).await?;
        Ok(skwod_crypto::link::safety_qr_payload(&ours, &theirs))
    }

    /// Check a code scanned from `user_id`'s screen. `Ok(None)`: not a safety code. `Ok(Some(n))`
    /// with `n` = the 60-digit number it corresponds to when it MATCHES (pass it to
    /// [`Engine::verify_contact`]); `Err(IdentityChanged)` when it is a safety code that does not
    /// match — someone may be in the middle, or it is this device's own code.
    pub async fn check_safety_qr(&mut self, user_id: &str, scanned: &str) -> Result<Option<String>, EngineError> {
        let (ours, theirs) = self.account_fingerprints(user_id).await?;
        match skwod_crypto::link::safety_qr_matches(scanned, &ours, &theirs) {
            None => Ok(None),
            Some(false) => Err(EngineError::IdentityChanged(user_id.to_string())),
            Some(true) => Ok(Some(if ours <= theirs { format!("{ours}{theirs}") } else { format!("{theirs}{ours}") })),
        }
    }

    /// Mark (or unmark) a contact **account** verified for exactly the devices we currently
    /// accept for them. Refused while any of their devices is unvouched (accept or reject that
    /// first). NOT bound to what the user looked at: apps go through [`Engine::verify_contact`];
    /// this is the primitive under it (and what unmarking uses).
    pub fn set_verified(&mut self, peer: &DeviceAddress, verified: bool) -> Result<(), EngineError> {
        let held = !self.held_devices(&peer.user_id).is_empty();
        let c = self.contacts.get_mut(&peer.user_id).ok_or(EngineError::Protocol("unknown contact"))?;
        if !verified {
            c.verified = None;
            // The user un-verified them here: no sibling's verification revives it (build 49).
            self.note_verification_change(&peer.user_id, false, true);
            return Ok(());
        }
        // (A blocked key may stay listed: it is not theirs to this user and does not stop this.)
        if held || c.live.is_empty() {
            return Err(EngineError::IdentityChanged(peer.user_id.clone()));
        }
        c.verified = Some(c.live_identities());
        self.note_verification_change(&peer.user_id, true, false);
        Ok(())
    }

    /// Whether the user verified this contact for exactly the devices they have now.
    pub fn is_verified(&self, peer: &DeviceAddress) -> bool {
        self.contact_verified(&peer.user_id)
    }

    /// The contact has unvouched devices or (for a verified contact) a changed device set, and
    /// the user chose to continue: accept the devices the banner SHOWED as theirs. `shown` is
    /// the [`Engine::accept_fingerprint`] the banner was drawn with; the directory is read again
    /// and, if what would be accepted is no longer exactly that set (a device added, removed or
    /// re-keyed in between), nothing is accepted and `IdentityChanged` is returned — the app
    /// shows the banner again for the new set (audit L2). The verified mark is cleared until
    /// they compare the safety number again. Anything held from those devices is then delivered.
    ///
    /// Build 55: this is also how the user takes on an UNVERIFIED contact's new key. The held
    /// payloads are delivered in the order they reached the mailbox, and our own other devices
    /// are told (they take the same set on, and only that set). Accept never forgets a Block: a
    /// blocked key is not part of what it takes on (nor of the fingerprint), and stays blocked
    /// until the user unblocks it (`unblock_identity_change`). The outbox sends what waited for
    /// it (`SkwodClient::accept_identity_change`).
    pub async fn accept_identity_change(&mut self, peer: &DeviceAddress, shown: &str) -> Result<(), EngineError> {
        self.pq_require_readable()?;
        let local = self.local()?;
        self.fetch_devices(&peer.user_id).await?;
        if !self.contacts.contains_key(&peer.user_id) {
            return Err(EngineError::Protocol("unknown contact"));
        }
        // Exactly what the banner showed: the held keys as they stand now must be that set (a
        // key listed since is not in it — refused, and the banner is drawn again). A blocked
        // key is never part of it and stays blocked.
        let now = self.held_fingerprint(&peer.user_id);
        if shown != now {
            return Err(EngineError::IdentityChanged(peer.user_id.clone()));
        }
        let shown_keys = self.held_devices(&peer.user_id);
        let accepted = self.take_on_unvouched(&peer.user_id, &shown_keys);
        let at = now_ms() as i64;
        self.note_accept(&peer.user_id, at);
        self.release_held(&local, &peer.user_id).await;
        if !accepted.is_empty() {
            self.tell_siblings_decision(&peer.user_id, now, accepted, true, at).await;
        }
        Ok(())
    }

    /// The 60-digit **account** safety number with `peer`'s user: one number per pair of
    /// accounts, over each side's sorted device-identity set (ours: this device + verified
    /// siblings; theirs: their chain-verified devices). Both sides compute the same value.
    pub async fn safety_number(&mut self, _my_user_id: &str, peer: &DeviceAddress) -> Result<String, EngineError> {
        let (ours, theirs) = self.account_fingerprints(&peer.user_id).await?;
        Ok(if ours <= theirs { format!("{ours}{theirs}") } else { format!("{theirs}{ours}") })
    }

    // ---- server rosters ----

    /// The identity key an approval by `user`:`device` must verify under — only a device we
    /// currently trust for that user (ourselves, a verified sibling, a chain-verified contact
    /// device of a contact who is not blocked).
    pub(super) fn approver_identity(&self, user: &str, device: &str) -> Option<Vec<u8>> {
        if self.user_id.as_deref() == Some(user) {
            return if self.device_id.as_deref() == Some(device) { Some(self.store.identity_key()) } else { self.siblings.get(device).cloned() };
        }
        let c = self.contacts.get(user)?;
        if c.blocked_unless(self.keyhold.rejected.get(user)) || !c.live.contains(device) {
            return None;
        }
        c.vouched.get(device).cloned()
    }

    /// Accept the users in `approvals` (the server's `member-approvals` list) into `server_id`'s
    /// roster — each only if the approval is signed by a trusted device of the pinned owner or of
    /// someone already accepted there, and is newer than the user's last removal.
    pub(super) fn apply_approvals(&mut self, server_id: &str, approvals: &serde_json::Value) {
        let owner = self.trusted_owner(server_id).cloned();
        let now = now_ms() as i64;
        loop {
            let mut progressed = false;
            for a in approvals.as_array().into_iter().flatten().take(MAX_SERVER_ARRAY) {
                let (Some(user), Some(approver), Some(device), Some(ts), Some(sig)) = (
                    a["user_id"].as_str(),
                    a["approver_user_id"].as_str(),
                    a["approver_device_id"].as_str(),
                    a["ts"].as_i64(),
                    a["signature"].as_str().and_then(|s| B64.decode(s).ok()),
                ) else {
                    continue;
                };
                let Some(roster) = self.rosters.get(server_id) else { return };
                if roster.members.contains(user) || approver == user {
                    continue;
                }
                // 0.57: a bot never joins a roster, whoever signed for it.
                // (Proven by a verified bot approval only: the host's flag never keeps a
                // member out.)
                if self.is_proven_bot(server_id, user) || self.is_proven_bot(server_id, approver) {
                    continue;
                }
                // Nor a bot that is gone, by an approval from before it went; and once the
                // skwod's pinned owner signed it off, only by that owner's later one.
                // (Fail closed: an owner removal with no time on record is never passed.)
                let (floor, owner_only) = self.bots.gone.floor(server_id, user);
                if floor.is_some_and(|f| ts <= f) || (owner_only && owner.as_deref() != Some(approver)) {
                    continue;
                }
                if floor.is_none() && self.bots.removed.contains_key(&(server_id.to_string(), user.to_string())) {
                    continue;
                }
                if ts <= roster.removed_at.get(user).copied().unwrap_or(0) || ts > now + APPROVAL_SKEW_MS {
                    continue;
                }
                if owner.as_deref() != Some(approver) && !roster.members.contains(approver) {
                    continue;
                }
                let Some(identity) = self.approver_identity(approver, device) else { continue };
                // Both halves once the approver's PQ key is anchored; EC alone only before.
                let ec_ok = skwod_crypto::link::verify_member_approval(&identity, server_id, user, approver, ts, &sig);
                let pq_sig = a["pq_signature"].as_str().and_then(|s| B64.decode(s).ok());
                let message = skwod_crypto::link::member_approval_message(server_id, user, approver, ts);
                if !self.pq_accepts(ec_ok, &identity, &message, pq_sig.as_deref()) {
                    continue;
                }
                if let Some(roster) = self.rosters.get_mut(server_id) {
                    roster.members.insert(user.to_string());
                    roster.held.remove(user);
                    roster.approved_by.insert(user.to_string(), approver.to_string());
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    }

    /// Show an event where the user will see it. With a sink (the app's message cache) the event
    /// must be durably written before this returns true; without one (tools, tests) it is queued
    /// for [`Engine::take_system_events`].
    fn show_event(&mut self, event: SystemEvent) -> bool {
        match &self.event_sink {
            Some(sink) => sink(&event),
            None => {
                self.events.push(event);
                true
            }
        }
    }

    /// Of `devices` (members' devices per the server), the ones that may hold our key for `scope`
    /// right now. Pure given the engine state; [`Engine::admit`] fetches approvals first.
    pub(super) fn clear_devices(&mut self, server_id: &str, scope: &str, devices: Vec<DeviceAddress>) -> Vec<DeviceAddress> {
        let local_user = self.user_id.clone().unwrap_or_default();
        // 0.57: bots, judged while the roster is in place (the gate reads it): which bot devices
        // pass, and who made each.
        let readers: BTreeSet<String> = devices.iter().map(|d| d.user_id.clone()).collect();
        let bot_pass: BTreeMap<DeviceAddress, Option<String>> = devices
            .iter()
            .filter(|d| self.is_proven_bot(server_id, &d.user_id))
            .filter(|d| scope.strip_prefix("channel:").is_some_and(|ch| self.bot_gate(server_id, ch, d, &readers)))
            .map(|d| (d.clone(), self.bots_creator(&d.user_id)))
            .collect();
        let Some(mut roster) = self.rosters.remove(server_id) else { return Vec::new() };
        let first_scope = !roster.cleared.contains_key(scope);
        let mut cleared = roster.cleared.remove(scope).unwrap_or_default();
        let seen_users: BTreeSet<String> = cleared.iter().map(|d| d.user_id.clone()).collect();
        let mut joined_now: BTreeSet<String> = BTreeSet::new();
        let mut out = Vec::new();
        let event = |kind: &str, d: &DeviceAddress, by: Option<String>| SystemEvent {
            kind: kind.into(),
            scope: scope.to_string(),
            user_id: d.user_id.clone(),
            device_id: if kind == "device_added" { d.device_id.clone() } else { String::new() },
            by_user_id: by,
            at_ms: now_ms(),
        };
        for d in devices {
            if d.user_id == local_user {
                out.push(d); // our own devices are governed by the sibling set
                continue;
            }
            // (Proven bots only. Someone the host merely flags as a bot is held like any
            // unapproved member, with the notice, until a member approval admits them.)
            if self.is_proven_bot(server_id, &d.user_id) {
                // 0.57: a bot. Never on the roster; keyed only through the bot gate, and only
                // after "<creator> added the bot" was shown in this channel.
                let Some(creator) = bot_pass.get(&d).cloned() else { continue };
                if cleared.contains(&d) {
                    out.push(d);
                    continue;
                }
                if self.show_event(event(super::bots::BOT_ADDED_EVENT, &d, creator)) {
                    cleared.insert(d.clone());
                    out.push(d);
                }
                continue;
            }
            if !roster.members.contains(&d.user_id) {
                // Listed by the server, approved by nobody we trust: no keys, and say so once.
                if roster.held.insert(d.user_id.clone()) {
                    self.show_event(event("member_held", &d, None));
                }
                continue;
            }
            // The first time we key a channel, its accepted members are the baseline.
            if first_scope || cleared.contains(&d) || joined_now.contains(&d.user_id) {
                cleared.insert(d.clone());
                out.push(d);
                continue;
            }
            let shown = if seen_users.contains(&d.user_id) {
                self.show_event(event("device_added", &d, None))
            } else {
                let by = roster.approved_by.get(&d.user_id).cloned();
                let shown = self.show_event(event("member_joined", &d, by));
                if shown {
                    joined_now.insert(d.user_id.clone());
                }
                shown
            };
            // No visible event, no key: retried on the next sync.
            if shown {
                cleared.insert(d.clone());
                out.push(d);
            }
        }
        roster.cleared.insert(scope.to_string(), cleared);
        self.rosters.insert(server_id.to_string(), roster);
        out
    }

    /// The membership gate for key distribution: which of `devices` (what the server says the
    /// devices of this key's audience are — a channel's readers, a call's participants) may
    /// receive our key for `scope` in `server_id`.
    pub(super) async fn admit(&mut self, server_id: &str, scope: &str, devices: Vec<DeviceAddress>) -> Vec<DeviceAddress> {
        let local_user = self.user_id.clone().unwrap_or_default();
        let users: BTreeSet<String> = devices.iter().filter(|d| d.user_id != local_user).map(|d| d.user_id.clone()).collect();
        // First look at this server from this device (we just joined, or this is the first build
        // that keeps a roster): the baseline is the server's WHOLE member list, not `devices`.
        // Those may be one channel's audience; taking them as the baseline would hold every
        // member who cannot read that channel as an unapproved stranger everywhere else. Only if
        // that list cannot be read are the members listed now the baseline, as before: a
        // smaller baseline holds more people, it never keys anyone extra.
        if self.ensure_roster(server_id).await.is_err() && !self.rosters.contains_key(server_id) {
            let mut roster = Roster {
                members: users.iter().filter(|u| !self.is_known_bot(server_id, u) && !self.bots.gone.recorded(server_id, u)).cloned().collect(),
                ..Roster::default()
            };
            roster.members.insert(local_user);
            self.baseline_without_requests(server_id, &mut roster);
            self.rosters.insert(server_id.to_string(), roster);
        }
        let unknown = users.iter().any(|u| !self.rosters[server_id].members.contains(u));
        // A bot listed that this device has not verified yet (just approved): look now.
        if users.iter().any(|u| !self.rosters[server_id].members.contains(u) && self.is_known_bot(server_id, u) && !self.is_proven_bot(server_id, u)) {
            let _ = self.sync_bots_soon(server_id).await;
        }
        if unknown {
            self.reconfirm_owner(server_id).await;
            if let Ok(v) = self.api.get(&format!("/api/servers/{}/member-approvals", enc(server_id))).await {
                self.apply_approvals(server_id, &v["approvals"]);
                self.pq_cosign_own_approvals(server_id, &v["approvals"]).await;
            }
        }
        self.clear_devices(server_id, scope, devices)
    }

    /// Make sure we keep a roster for `server_id`, taking the members the server lists NOW as
    /// the baseline if this is our first look (see [`Engine::admit`]).
    pub(super) async fn ensure_roster(&mut self, server_id: &str) -> Result<(), EngineError> {
        if self.rosters.contains_key(server_id) {
            return Ok(());
        }
        let devices = self.fetch_member_devices(server_id).await?;
        // 0.57: someone the host flags as a bot is not part of a baseline: held (with the
        // notice) like any unapproved member, admitted by a member approval as usual, never
        // silently dropped. A real bot is keyed only through its signed approval.
        // Nor a bot known gone from it: it waits for an approval from after it went.
        let mut roster = Roster {
            members: devices.into_iter().map(|d| d.user_id).filter(|u| !self.is_known_bot(server_id, u) && !self.bots.gone.recorded(server_id, u)).collect(),
            ..Roster::default()
        };
        roster.members.extend(self.user_id.clone());
        self.baseline_without_requests(server_id, &mut roster);
        self.rosters.insert(server_id.to_string(), roster);
        Ok(())
    }

    /// A user who asked to be provisioned before we had a roster is not part of the baseline:
    /// they stay held until someone approves them.
    fn baseline_without_requests(&mut self, server_id: &str, roster: &mut Roster) {
        let pending: Vec<(String, String)> = self.join_requests.iter().filter(|(s, _)| s == server_id).cloned().collect();
        for key in pending {
            roster.members.remove(&key.1);
            roster.held.insert(key.1.clone());
            self.join_requests.remove(&key);
        }
    }

    /// A user this device does not accept in `server_id` asked to be provisioned. Nothing is
    /// signed or sent; the user is flagged as held and the app is told once, so the owner can
    /// decide (`"join_request"` notice: `user_id` = the requester, `device_id` = the SERVER id).
    pub(super) fn note_join_request(&mut self, server_id: &str, user_id: &str) {
        // No roster yet (we have not baselined this server): remember the request so the
        // baseline, when it is taken, leaves this user OUT instead of grandfathering them in.
        let fresh = match self.rosters.get_mut(server_id) {
            Some(roster) => roster.held.insert(user_id.to_string()),
            None => self.join_requests.insert((server_id.to_string(), user_id.to_string())),
        };
        if fresh {
            self.notice("join_request", user_id, server_id, false);
        }
    }

    /// Approve `user_id` as a member of `server_id`: sign the approval with this device's
    /// identity key, publish it for the other members to verify, and accept the user here.
    ///
    /// This is the ONLY place an approval is signed, and it is reached only from an explicit
    /// user action — approving a join request, or tapping "Let in" on a member shown as held.
    /// Nothing the server or another user sends ever leads here on its own.
    pub async fn approve_member(&mut self, server_id: &str, user_id: &str) -> Result<(), EngineError> {
        let local = self.local()?;
        if user_id == local.user_id {
            return Ok(());
        }
        if self.is_proven_bot(server_id, user_id) {
            return Err(EngineError::Protocol("a bot is added with its own approval, not as a member"));
        }
        // A bot the skwod's owner removed comes back only by the owner's approval: every other
        // member's device refuses anyone else's (`apply_approvals`).
        if self.bots.gone.floor(server_id, user_id).1 && self.trusted_owner(server_id) != Some(&local.user_id) {
            return Err(EngineError::Protocol("the skwod's owner removed this bot: only the owner can let it in"));
        }
        self.ensure_roster(server_id).await?;
        let ts = now_ms() as i64;
        let signature = self.store.sign_member_approval(server_id, user_id, &local.user_id, ts)?;
        let mut body = serde_json::json!({ "user_id": user_id, "approver_device_id": local.device_id, "ts": ts, "signature": B64.encode(signature) });
        // Hybrid PQ identity: the ML-DSA twin (an older host drops it; members then see EC only).
        if let Some(pq) = self.pq_cosign_b64(&skwod_crypto::link::member_approval_message(server_id, user_id, &local.user_id, ts)) {
            body["pq_signature"] = serde_json::Value::String(pq);
        }
        // The record is what every other member's device waits for. One that never left (no
        // connection, a busy server) is an error, so it is asked for again: taken as done here,
        // the newcomer stayed held for everyone else. What the server answered for good (an old
        // one without the route, a refusal) changes nothing here: the approval stands on this
        // device, and a server that drops the record only keeps the newcomer held for others.
        if let Err(e) = self.api.post(&format!("/api/servers/{}/member-approvals", enc(server_id)), body).await {
            if super::worth_asking_again(&e) {
                return Err(e.into());
            }
        }
        if let Some(roster) = self.rosters.get_mut(server_id) {
            roster.members.insert(user_id.to_string());
            roster.held.remove(user_id);
            roster.approved_by.insert(user_id.to_string(), local.user_id);
        }
        Ok(())
    }

    /// Build 83: the members who let US into `server_id`, by the approvals the server holds that
    /// name this account, each checked against the key this device holds for the approver's
    /// device (`approver_identity`: a device of theirs we accept, never a key the server hands
    /// us here). A newcomer could finish joining only while the skwod's owner was online, even
    /// when another member had let them in; these are who they may ask, and take the skwod's key
    /// from, instead.
    ///
    /// What this trusts: that the member really let us in is proven by their signature; that
    /// they are a member at all is the server's word (a newcomer has nothing else to go on). So a
    /// dishonest host could have a newcomer take a space key of its choosing, which decides the
    /// channel and skwod NAMES they see. It gives no access to messages: those are under each
    /// member's own sender keys. The owner's pin is untouched, and such a key is provisional: it
    /// is remembered as taken from a member (`key_taken_from_member`), and the pinned owner's
    /// key, when it comes, replaces it.
    pub(super) async fn let_in_by(&mut self, server_id: &str) -> Vec<String> {
        let Some(me) = self.user_id.clone() else { return Vec::new() };
        // Only someone this device already counts as a member (its roster), as for any approval.
        if self.ensure_roster(server_id).await.is_err() {
            return Vec::new();
        }
        let Ok(v) = self.api.get(&format!("/api/servers/{}/member-approvals", enc(server_id))).await else { return Vec::new() };
        self.who_let_us_in(server_id, &me, &v["approvals"])
    }

    /// The check behind [`Engine::let_in_by`], on the approvals the server listed.
    pub(super) fn who_let_us_in(&self, server_id: &str, me: &str, approvals: &serde_json::Value) -> Vec<String> {
        let now = now_ms() as i64;
        let mut out: Vec<String> = Vec::new();
        for a in approvals.as_array().into_iter().flatten().take(MAX_SERVER_ARRAY) {
            let (Some(user), Some(approver), Some(device), Some(ts), Some(sig)) = (
                a["user_id"].as_str(),
                a["approver_user_id"].as_str(),
                a["approver_device_id"].as_str(),
                a["ts"].as_i64(),
                a["signature"].as_str().and_then(|s| B64.decode(s).ok()),
            ) else {
                continue;
            };
            if user != me || approver == me || approver.len() > 128 || ts > now + APPROVAL_SKEW_MS || out.iter().any(|o| o == approver) {
                continue;
            }
            if self.is_proven_bot(server_id, approver) || self.is_known_bot(server_id, approver) {
                continue;
            }
            if !self.rosters.get(server_id).is_some_and(|r| r.members.contains(approver)) {
                continue;
            }
            let Some(identity) = self.approver_identity(approver, device) else { continue };
            let ec_ok = skwod_crypto::link::verify_member_approval(&identity, server_id, user, approver, ts, &sig);
            let pq_sig = a["pq_signature"].as_str().and_then(|s| B64.decode(s).ok());
            let message = skwod_crypto::link::member_approval_message(server_id, user, approver, ts);
            if !self.pq_accepts(ec_ok, &identity, &message, pq_sig.as_deref()) {
                continue;
            }
            out.push(approver.to_string());
            if out.len() >= MAX_APPROVERS_ASKED {
                break;
            }
        }
        out
    }

    /// Build 83: remember that the key we hold for `server_id` came from `approver`, a member who
    /// let us in, not from its owner. Kept in the roster (it is saved with it) under our own
    /// user id, which nothing else writes: an approval for someone already in a roster is skipped.
    pub(super) fn note_key_from_member(&mut self, server_id: &str, approver: &str) {
        let Some(me) = self.user_id.clone() else { return };
        if let Some(roster) = self.rosters.get_mut(server_id) {
            roster.approved_by.insert(me, approver.to_string());
        }
    }

    /// Whether the key held for `server_id` was taken from a member who let us in.
    pub(super) fn key_taken_from_member(&self, server_id: &str) -> bool {
        let Some(me) = self.user_id.as_ref() else { return false };
        self.rosters.get(server_id).is_some_and(|r| r.approved_by.contains_key(me))
    }

    /// The owner's key is held now: the note above is dropped.
    pub(super) fn key_is_the_owners(&mut self, server_id: &str) {
        let Some(me) = self.user_id.clone() else { return };
        if let Some(roster) = self.rosters.get_mut(server_id) {
            roster.approved_by.remove(&me);
        }
    }

    /// Users the server lists in `server_id` that this device is holding (no trusted approval).
    pub fn held_members(&self, server_id: &str) -> Vec<String> {
        self.rosters.get(server_id).map(|r| r.held.iter().cloned().collect()).unwrap_or_default()
    }

    /// Forget a removed member: they need a fresh approval (newer than now) to come back, and
    /// their devices must be shown again before they get a key.
    pub(super) fn roster_remove(&mut self, server_id: &str, user_id: &str) {
        if let Some(roster) = self.rosters.get_mut(server_id) {
            roster.members.remove(user_id);
            roster.held.remove(user_id);
            roster.approved_by.remove(user_id);
            roster.removed_at.insert(user_id.to_string(), now_ms() as i64);
            for devices in roster.cleared.values_mut() {
                devices.retain(|d| d.user_id != user_id);
            }
        }
    }

    /// Pin `owner` as the owner of `server_id`, recording where the pin came from.
    pub(super) fn pin_owner(&mut self, server_id: &str, owner: &str, source: OwnerSource) {
        self.expected_provisioner.insert(server_id.to_string(), owner.to_string());
        self.owner_sources.insert(server_id.to_string(), source);
    }

    /// The pinned owner of `server_id` — only if the pin has a known, trustworthy source. A
    /// `legacy-unknown` pin is not returned: it must not authorize a space key or an approval.
    pub(super) fn trusted_owner(&self, server_id: &str) -> Option<&String> {
        self.owner_sources.get(server_id).and(self.expected_provisioner.get(server_id))
    }

    /// The owner pins a sibling device may be told about: trusted ones only. A `legacy-unknown`
    /// pin is never propagated (it would arrive looking as trustworthy as any other).
    pub(super) fn owner_pins_to_share(&self) -> Vec<(String, String)> {
        self.expected_provisioner
            .iter()
            .filter(|(server, _)| self.owner_sources.contains_key(*server))
            .map(|(s, o)| (s.clone(), o.clone()))
            .take(MAX_SERVER_ARRAY)
            .collect()
    }

    /// A verified sibling told us its owner pins. Each is taken only where we hold no TRUSTED pin
    /// (a trusted pin is never replaced; a `legacy-unknown` one gives way to the sibling's).
    pub(super) fn accept_sibling_pins(&mut self, pins: Vec<(String, String)>) {
        for (server_id, owner) in pins.into_iter().take(MAX_SERVER_ARRAY) {
            if server_id.len() <= 128 && owner.len() <= 128 && self.trusted_owner(&server_id).is_none() {
                self.pin_owner(&server_id, &owner, OwnerSource::Sibling);
            }
        }
    }

    /// Re-confirm a `legacy-unknown` pin from an owner attestation (`{owner_id, signature}`)
    /// signed by the PINNED instance key. It only ever confirms the owner already pinned: an
    /// attestation naming anyone else changes nothing. Returns whether the pin is now trusted.
    pub(super) fn apply_owner_attestation(&mut self, server_id: &str, attestation: &serde_json::Value) -> bool {
        if self.trusted_owner(server_id).is_some() {
            return true;
        }
        let (Some(pinned_owner), Some(instance_key)) = (self.expected_provisioner.get(server_id).cloned(), self.pinned_instance_key.clone()) else {
            return false;
        };
        let (Some(owner), Some(sig)) = (attestation["owner_id"].as_str(), attestation["signature"].as_str().and_then(|s| B64.decode(s).ok())) else {
            return false;
        };
        if owner != pinned_owner || !skwod_crypto::instance::verify_owner_attestation(&instance_key, server_id, owner, &sig) {
            return false;
        }
        // With a post-quantum instance key pinned, its co-signature is required too.
        if !skwod_crypto::instance::owner_attestation_message(server_id, owner).is_some_and(|m| self.pq_cosign_ok(&instance_key, &m, attestation)) {
            return false;
        }
        self.owner_sources.insert(server_id.to_string(), OwnerSource::InstanceSigned);
        true
    }

    /// Try (at most once a minute per server) to re-confirm a `legacy-unknown` owner pin.
    pub(super) async fn reconfirm_owner(&mut self, server_id: &str) {
        if self.trusted_owner(server_id).is_some() || !self.expected_provisioner.contains_key(server_id) {
            return;
        }
        if self.owner_rechecked.get(server_id).is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(60)) {
            return;
        }
        self.owner_rechecked.insert(server_id.to_string(), std::time::Instant::now());
        // Fetched (and matched to the pin) for the checks below; without it they fail closed.
        let _ = self.pq_instance_key().await;
        if let Ok(v) = self.api.get(&format!("/api/servers/{}/owner-attestation", enc(server_id))).await {
            self.apply_owner_attestation(server_id, &v);
        }
    }

    /// The owner of `server_id` as this device has it PINNED from a trustworthy source, or
    /// `None`: our own create flow, the join we made, a verified sibling device (`OwnerPins`),
    /// or a pre-provenance pin re-confirmed by the pinned instance key. It is the trust anchor
    /// for space keys and member approvals, so nothing the server merely *lists* is ever written
    /// into it, and a pin of unknown origin does not count.
    pub async fn space_owner(&mut self, server_id: &str) -> Option<String> {
        self.reconfirm_owner(server_id).await;
        self.trusted_owner(server_id).cloned()
    }

    /// The account that owns the INSTANCE (the host), as attested by the pinned instance key
    /// (`GET /api/instance/owner-attestation`), or `None` when no instance key is pinned, the
    /// server has none, or the signature does not hold. This is the instance's own word about
    /// itself: good for instance-level cosmetics (the skwod icon), never for keys or approvals.
    /// The caller pins the first answer (see `SkwodClient::instance_owner`).
    pub async fn attested_instance_owner(&mut self) -> Option<String> {
        let instance_key = self.pinned_instance_key.clone()?;
        let pq_key = self.pq_instance_key().await.ok()?;
        let v = self.api.get("/api/instance/owner-attestation").await.ok()?;
        let owner = check_instance_owner(&instance_key, &v)?;
        // With a post-quantum instance key pinned, its co-signature is required too.
        match pq_key {
            Some(key) => instance_pq::cosigned(&key, &instance_key, &skwod_crypto::instance::instance_owner_message(&owner), &v).then_some(owner),
            None => Some(owner),
        }
    }

    /// Record what the SERVER says the owners of our servers are (`GET /api/servers`). Display
    /// only: kept apart from the pinned owners, and never read by space-key acceptance, approval
    /// verification or anything else that decides trust.
    pub(super) fn note_claimed_owners(&mut self, servers: &serde_json::Value) {
        for s in servers.as_array().into_iter().flatten().take(MAX_SERVER_ARRAY) {
            if let (Some(id), Some(owner)) = (s["server_id"].as_str(), s["owner_id"].as_str()) {
                self.claimed_owners.insert(id.to_string(), owner.to_string());
            }
        }
    }

    /// Who the server CLAIMS owns `server_id` — for labels only (e.g. a crown in a member list).
    /// Never a basis for trusting anything that user says or signs.
    pub async fn space_owner_claimed(&mut self, server_id: &str) -> Option<String> {
        if !self.claimed_owners.contains_key(server_id) {
            if let Ok(resp) = self.api.get("/api/servers").await {
                self.note_claimed_owners(&resp["servers"]);
            }
        }
        self.claimed_owners.get(server_id).cloned()
    }

    /// Drain membership events that had no sink to go to (see [`EventSink`]).
    pub fn take_system_events(&mut self) -> Vec<SystemEvent> {
        std::mem::take(&mut self.events)
    }

    /// Install the sink that shows membership events (the app's encrypted message cache).
    pub fn set_event_sink(&mut self, sink: EventSink) {
        // Anything queued before the sink existed goes through it now.
        let queued = std::mem::take(&mut self.events);
        self.events = queued.into_iter().filter(|e| !sink(e)).collect();
        self.event_sink = Some(sink);
    }

    /// The DM conversation (if any) this account has with `user_id` — where a notice about that
    /// contact belongs.
    pub async fn dm_conversation_with(&mut self, user_id: &str) -> Option<String> {
        let find = |e: &Engine| {
            e.dm_participants.iter().find(|(_, users)| users.len() <= 2 && users.iter().any(|u| u == user_id)).map(|(id, _)| id.clone())
        };
        if let Some(id) = find(self) {
            return Some(id);
        }
        self.dm_participants.clear();
        let _ = self.conversation_participants("").await;
        find(self)
    }
}

/// Validate an instance-owner attestation (`{owner_id, signature}`) against the pinned key.
pub(super) fn check_instance_owner(instance_key: &[u8], attestation: &serde_json::Value) -> Option<String> {
    let owner = attestation["owner_id"].as_str().filter(|o| !o.is_empty() && o.len() <= 128)?;
    let sig = attestation["signature"].as_str().and_then(|s| B64.decode(s).ok())?;
    skwod_crypto::instance::verify_instance_owner(instance_key, owner, &sig).then(|| owner.to_string())
}
