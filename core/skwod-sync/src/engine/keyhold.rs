//! Build 55: a contact's KEY CHANGE puts traffic with the new key on hold, in both directions,
//! until the user of THIS device decides. docs/SECURITY.md → "Key changes are held" states the
//! rule; this file keeps the decisions.
//!
//! What counts as a key change is decided where the contact's devices are folded in
//! (`trust.rs`, `Engine::update_contact`): a listed device whose identity key this device never
//! accepted and that no already-trusted device of theirs vouched for (a reset, a restore without
//! a link, a reinstall — or a device the host made up). Those devices are `unvouched`. A device
//! linked and vouched for by one of their trusted devices is not a key change; the first contact
//! with an account is trust on first use. Neither is held.
//!
//! While a contact has such a device ("held"):
//! - nothing is encrypted to it: sender keys and sealed fan-out skip it (`send_content`), and a
//!   direct message to that contact waits in the outbox as "on hold" (`dm_targets`); in a GROUP
//!   direct message only the held contact is skipped;
//! - what it sends is read without keeping a session and put in `held_inbound`, never shown as
//!   a message and never in a notification preview;
//! - Accept (`accept_identity_change`) delivers what was held, in order, and the outbox sends
//!   what waited; Block (`reject_identity_change`) discards what was held and drops whatever
//!   that key sends from then on, unread.
//!
//! The hold itself is derived from `ContactTrust` (which a 0.54 build also keeps), so a build
//! that does not know the section below still holds: what it loses is only the Block list (the
//! key is held again, and the user is asked again) and siblings' accepts that were waiting.
//!
//! The user's OWN devices share these decisions (`Content::KeyDecision`), as they share
//! verifications (build 49): one device's accept or Block counts on its siblings, never on
//! anyone else's devices. A sibling's accept names the exact set it accepted (the accept
//! fingerprint): it takes effect here only for that set, and waits (bounded) until this device
//! sees the same listing.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use skwod_crypto::DeviceAddress;

use super::b49::Source;
use super::{now_ms, Content, Engine, EngineError, SecurityNotice};

/// Engine-state section holding [`KeyHoldState`] (build 55). Skipped by a build that does not
/// know it; also written into the key backup.
pub(super) const SECTION_KEYHOLD: u8 = 0xA4;
/// Held inbound payloads older than this (by the time they reached the mailbox) are dropped.
pub(super) const MAX_HELD_AGE_MS: i64 = 30 * 24 * 3_600_000;
/// Contacts with a blocked key remembered, and blocked keys per contact.
const MAX_REJECTED_USERS: usize = 4096;
const MAX_REJECTED_PER_USER: usize = 16;
/// Siblings' accepts waiting for this device's listing to match.
const MAX_PENDING_ACCEPTS: usize = 512;
/// Siblings' Blocks of keys this device has not seen listed yet (review 0.54 L1).
const MAX_PENDING_BLOCKS: usize = 512;
/// Keys one decision may name.
const MAX_DECISION_KEYS: usize = 32;

/// A sibling accepted a contact's new key(s) for exactly the set with `fingerprint`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(super) struct PendingAccept {
    pub fingerprint: String,
    /// The (device, key) pairs it accepted: exactly these, never more.
    pub keys: Vec<(String, Vec<u8>)>,
    pub at: i64,
    pub source: Source,
}

/// A sibling blocked key(s) of a contact that this device has not seen listed yet (review 0.54
/// L1). Applied when the key shows up here, held — so the user is not asked again about a key
/// they already blocked on another of their devices.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(super) struct PendingBlock {
    /// The identity keys blocked there (never more than `MAX_DECISION_KEYS`).
    pub keys: Vec<Vec<u8>>,
    pub at: i64,
    pub source: Source,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub(super) struct KeyHoldState {
    /// User → identity keys the user blocked ("Block this key"), with when. Never held again:
    /// what such a key sends is dropped unread and nothing is sent to it.
    pub rejected: BTreeMap<String, BTreeMap<Vec<u8>, i64>>,
    /// User → when the user (here or on a sibling) last accepted a key change for them.
    pub accepted_at: BTreeMap<String, i64>,
    /// User → a sibling's accept that did not match this device's listing yet.
    pub pending_accepts: BTreeMap<String, PendingAccept>,
    /// User → the accept fingerprint of the hold a "message held" notification was last raised
    /// for: one per key change, not one per message.
    pub notified: BTreeMap<String, String>,
    /// User → a sibling's Block of keys not listed here yet. Not part of the struct's postcard
    /// encoding (which a 0.54 build reads and cannot grow): written AFTER it in the same
    /// section, where that build's reader stops (`export` / `import`).
    #[serde(skip)]
    pub pending_blocks: BTreeMap<String, PendingBlock>,
}

impl KeyHoldState {
    pub(super) fn import(body: Option<&[u8]>) -> Self {
        let Some((mut s, rest)) = body.and_then(|b| postcard::take_from_bytes::<KeyHoldState>(b).ok()) else { return Self::default() };
        // Absent (written by a build before review 0.54) or unreadable: nothing waiting.
        s.pending_blocks = postcard::from_bytes(rest).unwrap_or_default();
        s.bound();
        s
    }

    fn export(&self) -> Vec<u8> {
        let mut out = postcard::to_stdvec(self).expect("engine state serialization is infallible");
        out.extend(postcard::to_stdvec(&self.pending_blocks).expect("engine state serialization is infallible"));
        out
    }

    fn bound(&mut self) {
        while self.rejected.len() > MAX_REJECTED_USERS {
            self.rejected.pop_first();
        }
        for keys in self.rejected.values_mut() {
            while keys.len() > MAX_REJECTED_PER_USER {
                // The oldest decision goes first.
                if let Some(oldest) = keys.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone()) {
                    keys.remove(&oldest);
                }
            }
        }
        while self.pending_accepts.len() > MAX_PENDING_ACCEPTS {
            self.pending_accepts.pop_first();
        }
        while self.pending_blocks.len() > MAX_PENDING_BLOCKS {
            self.pending_blocks.pop_first();
        }
        for p in self.pending_blocks.values_mut() {
            p.keys.truncate(MAX_DECISION_KEYS);
        }
        while self.notified.len() > MAX_REJECTED_USERS {
            self.notified.pop_first();
        }
        while self.accepted_at.len() > MAX_REJECTED_USERS {
            self.accepted_at.pop_first();
        }
    }
}

/// Is this decoded payload something a person would see as a message (what the "N messages
/// held" row counts and what may raise a "message held" notification)? Keys, resets and other
/// control traffic are held too, but are not "messages".
pub(super) fn is_visible(content: &Content) -> bool {
    match content {
        Content::Chat { .. } | Content::ChatResend { .. } | Content::DmReply { .. } => true,
        Content::Grouped { inner, .. } => Content::decode(inner).is_some_and(|c| matches!(c, Content::Chat { .. } | Content::DmReply { .. })),
        _ => false,
    }
}

impl Engine {
    // ---- the hold, as derived from what this device trusts ----

    /// Has the user blocked this identity key for `user`?
    pub(super) fn key_rejected(&self, user: &str, identity: &[u8]) -> bool {
        self.keyhold.rejected.get(user).is_some_and(|k| k.contains_key(identity))
    }

    /// The devices of `user` that are held: listed, vouched for by nobody, not blocked.
    pub(super) fn held_devices(&self, user: &str) -> Vec<(String, Vec<u8>)> {
        let Some(c) = self.contacts.get(user) else { return Vec::new() };
        c.unvouched.iter().filter(|(_, k)| !self.key_rejected(user, k)).map(|(d, k)| (d.clone(), k.clone())).collect()
    }

    /// Direct messages with `user` are on hold until the user decides: one of their devices is
    /// a key change nobody accepted, or (as before) they were verified and their devices changed.
    pub fn contact_held(&self, user: &str) -> bool {
        self.contact_blocked(user) || self.contacts.get(user).is_some_and(|c| c.unvouched.values().any(|k| !self.key_rejected(user, k)))
    }

    /// The user blocked a key `user`'s account lists now (and nothing else of theirs is held).
    pub fn contact_key_blocked(&self, user: &str) -> bool {
        self.contacts.get(user).is_some_and(|c| c.unvouched.values().any(|k| self.key_rejected(user, k)))
    }

    /// How many MESSAGES (not keys or other control traffic) from `user`'s held devices are
    /// waiting for the user's decision.
    pub fn held_message_count(&self, user: &str) -> u32 {
        let now = now_ms() as i64;
        self.held_inbound
            .iter()
            .filter(|h| h.sender.user_id == user && now - h.received_at <= MAX_HELD_AGE_MS)
            // (From a device already trusted: only waiting to be filed, not for a decision.)
            .filter(|h| !self.contact_device_trusted(&h.sender))
            .filter(|h| Content::decode(&h.plaintext).is_some_and(|c| is_visible(&c)))
            .count() as u32
    }

    /// Held payloads that are past their age, or from a key the user blocked, are dropped, and
    /// the rest kept within their byte budgets (oldest first). Also run on load: a state written
    /// by an earlier build may hold more, or carry a host-stamped time in the future (which is
    /// brought back to now, so it ages out like the rest).
    pub(super) fn prune_held(&mut self) {
        let now = now_ms() as i64;
        for h in &mut self.held_inbound {
            h.received_at = h.received_at.min(now);
        }
        let rejected = &self.keyhold.rejected;
        let contacts = &self.contacts;
        self.held_inbound.retain(|h| {
            if now - h.received_at > MAX_HELD_AGE_MS {
                return false;
            }
            let key = contacts.get(&h.sender.user_id).and_then(|c| c.unvouched.get(&h.sender.device_id));
            !key.is_some_and(|k| rejected.get(&h.sender.user_id).is_some_and(|r| r.contains_key(k)))
        });
        self.bound_held_bytes();
    }

    /// A visible message from a held device was just held: say so, once per HOLD — until the
    /// user decides or the hold ends. A contact who reinstalls again and again while the hold is
    /// open (each new key supersedes the last unaccepted one) makes no further notification.
    pub(super) fn note_held_arrival(&mut self, user: &str) {
        let fingerprint = self.accept_fingerprint(user);
        if self.keyhold.notified.contains_key(user) {
            return;
        }
        self.keyhold.notified.insert(user.to_string(), fingerprint);
        self.keyhold.bound();
        if !self.held_arrivals.iter().any(|u| u == user) {
            self.held_arrivals.push(user.to_string());
        }
    }

    /// Contacts a held message arrived from since the last call — once per key change. A
    /// notification for one says only "Message held: <Name>'s security key changed" (never
    /// what was held).
    pub fn take_held_arrivals(&mut self) -> Vec<String> {
        std::mem::take(&mut self.held_arrivals)
    }

    // ---- decisions ----

    /// The keys a decision about `user` covers right now: their held devices — never a key the
    /// user blocked (`held_devices`).
    fn decision_keys(&self, user: &str) -> Vec<(String, Vec<u8>)> {
        self.held_devices(user)
    }

    /// The fingerprint of what Accept would take on for `user`: their live devices and the
    /// HELD ones (a blocked key is not part of it, so no accept can ever cover one).
    pub(super) fn held_fingerprint(&self, user: &str) -> String {
        let Some(c) = self.contacts.get(user) else { return String::new() };
        c.accept_fingerprint_over(&self.decision_keys(user).into_iter().collect())
    }

    /// An accept took the contact's held devices on: note when. A Block is NEVER cleared by an
    /// accept (here or a sibling's) — only by the user's own "unblock" (`unblock_identity_change`).
    pub(super) fn note_accept(&mut self, user: &str, at: i64) {
        self.keyhold.accepted_at.insert(user.to_string(), at);
        self.keyhold.pending_accepts.remove(user);
        self.keyhold.notified.remove(user);
        self.keyhold.bound();
    }

    /// The core of an accept, shared by the user's own (`accept_identity_change`) and a
    /// sibling's: exactly the named held devices (`keys`, what the banner showed) become theirs
    /// — each only if it is still listed under that key and not blocked; anything else stays
    /// held. The verified mark is cleared.
    pub(super) fn take_on_unvouched(&mut self, user: &str, keys: &[(String, Vec<u8>)]) -> Vec<(String, Vec<u8>)> {
        let held = self.decision_keys(user);
        let take: Vec<(String, Vec<u8>)> = keys.iter().filter(|k| held.contains(k)).cloned().collect();
        let Some(c) = self.contacts.get_mut(user) else { return Vec::new() };
        let mut accepted = Vec::new();
        for (device, identity) in take {
            c.unvouched.remove(&device);
            c.vouched.insert(device.clone(), identity.clone());
            c.live.insert(device.clone());
            accepted.push((device, identity));
        }
        c.verified = None;
        // Only a verification made after this counts from a sibling (build 49).
        self.note_verification_change(user, false, false);
        for (device, identity) in &accepted {
            let addr = DeviceAddress::new(user.to_string(), device.clone());
            // The user's decision is what puts this key on record (nothing a message carried
            // did); a session with any other key is retired with it.
            let _ = self.store.accept_identity(&addr, identity);
        }
        self.collect_identity_changes();
        accepted
    }

    /// Deliver, in the order they reached the mailbox, the held payloads from `user`'s devices
    /// that are now trusted. Anything from a device that is still not trusted stays held.
    pub(super) async fn release_held(&mut self, local: &DeviceAddress, user: &str) {
        self.prune_held();
        let (mut mine, rest): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.held_inbound).into_iter().partition(|h| h.sender.user_id == user && self.contact_device_trusted(&h.sender));
        self.held_inbound = rest;
        mine.sort_by_key(|h| h.received_at);
        // (Read before any session was known for them: they arrived on none.)
        self.spq.arrived_on = None;
        for h in mine {
            self.handle_content(local, h.sender, &h.plaintext, h.received_at).await;
        }
    }

    /// Keep a message from a device this one ACCEPTS whose conversation could not be looked up.
    /// It shares the held queue (persisted, bounded, aged out) but is no key change: nobody is
    /// told or asked anything.
    pub(super) fn keep_to_file(&mut self, sender: DeviceAddress, plaintext: &[u8], received_at: i64) {
        let of_user = self.held_inbound.iter().filter(|h| h.sender.user_id == sender.user_id).count();
        if !self.accepts_device(&sender)
            || plaintext.len() > super::trust::MAX_HELD_BYTES_PER_USER
            || of_user >= super::trust::MAX_HELD_PER_USER
            || self.held_inbound.len() >= super::trust::MAX_HELD_INBOUND
            || self.held_inbound.iter().any(|h| h.sender == sender && h.plaintext == plaintext)
        {
            return;
        }
        self.held_inbound.push(super::trust::HeldInbound { sender, plaintext: plaintext.to_vec(), received_at: received_at.min(now_ms() as i64) });
        self.bound_held_bytes();
    }

    /// File what [`Self::keep_to_file`] kept, oldest first. What still cannot be looked up is
    /// kept again.
    pub(super) async fn file_waiting(&mut self, local: &DeviceAddress) {
        let waiting: Vec<bool> = self.held_inbound.iter().map(|h| self.accepts_device(&h.sender)).collect();
        if !waiting.contains(&true) {
            return;
        }
        self.prune_held();
        let (mut mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.held_inbound).into_iter().partition(|h| self.accepts_device(&h.sender));
        self.held_inbound = rest;
        mine.sort_by_key(|h| h.received_at);
        self.spq.arrived_on = None;
        for h in mine {
            self.handle_content(local, h.sender, &h.plaintext, h.received_at).await;
        }
    }

    /// "Block this key": the user does not take `user`'s new key(s). What they sent is
    /// discarded, whatever those keys send from now on is dropped unread, and nothing is sent
    /// to them; the user is not asked about these keys again. `shown` is the accept
    /// fingerprint the banner was drawn with: if the listing has changed since, nothing is
    /// blocked and `IdentityChanged` comes back (as for Accept). A sibling is told.
    pub async fn reject_identity_change(&mut self, user: &str, shown: &str) -> Result<(), EngineError> {
        self.fetch_devices(user).await?;
        if self.held_fingerprint(user) != shown {
            return Err(EngineError::IdentityChanged(user.to_string()));
        }
        let fingerprint = shown.to_string();
        let keys = self.decision_keys(user);
        if keys.is_empty() {
            return Ok(());
        }
        let at = now_ms() as i64;
        self.apply_reject(user, &keys, at);
        self.tell_siblings_decision(user, fingerprint, keys, false, at).await;
        Ok(())
    }

    pub(super) fn apply_reject(&mut self, user: &str, keys: &[(String, Vec<u8>)], at: i64) {
        let r = self.keyhold.rejected.entry(user.to_string()).or_default();
        for (_, k) in keys.iter().take(MAX_DECISION_KEYS) {
            r.insert(k.clone(), at);
        }
        self.keyhold.pending_accepts.remove(user);
        self.keyhold.bound();
        let devices: BTreeSet<&String> = keys.iter().map(|(d, _)| d).collect();
        self.held_inbound.retain(|h| !(h.sender.user_id == user && devices.contains(&h.sender.device_id)));
        // Channel rows held from those devices for a re-read go too: never read later.
        self.drop_held_rows(user, &devices);
        if !self.contact_held(user) {
            self.keyhold.notified.remove(user);
        }
    }

    /// Undo "Block this key" for `user` — the user's explicit action, and the ONLY thing that
    /// lifts a Block: their blocked keys are held again (and asked about). Not shared with
    /// siblings (each device's user unblocks there).
    pub fn unblock_identity_change(&mut self, user: &str) {
        self.keyhold.rejected.remove(user);
        self.keyhold.pending_blocks.remove(user);
    }

    // ---- siblings ----

    /// Tell our own verified devices about a decision (best-effort: a sibling that misses it
    /// still holds, and its user is asked there).
    pub(super) async fn tell_siblings_decision(&mut self, user: &str, fingerprint: String, keys: Vec<(String, Vec<u8>)>, accept: bool, at: i64) {
        let Ok(local) = self.local() else { return };
        let targets: Vec<DeviceAddress> =
            self.siblings.keys().filter(|d| **d != local.device_id).map(|d| DeviceAddress::new(local.user_id.clone(), d.clone())).collect();
        if targets.is_empty() || self.passive {
            return;
        }
        let keys = keys.into_iter().take(MAX_DECISION_KEYS).collect();
        let _ = self.send_content(&targets, &Content::KeyDecision { user: user.to_string(), fingerprint, keys, accept, at }).await;
    }

    /// `KeyDecision` from `sender`, already checked to be one of our own verified devices.
    /// Returns the contact whose held messages may now be released.
    pub(super) fn on_key_decision(&mut self, sender: &DeviceAddress, user: String, fingerprint: String, keys: Vec<(String, Vec<u8>)>, accept: bool, at: i64) -> Option<String> {
        if user.is_empty() || user.len() > 128 || fingerprint.len() > 128 || keys.len() > MAX_DECISION_KEYS || at > now_ms() as i64 + 10 * 60 * 1000 {
            return None;
        }
        if self.user_id.as_deref() == Some(user.as_str()) {
            return None;
        }
        let identity = self.siblings.get(&sender.device_id).cloned()?;
        let source = Source { device: sender.device_id.clone(), identity };
        // Ordering. A Block applies to keys still held here (a key already accepted here is
        // not un-accepted by a sibling's Block). An accept never lifts a Block, whenever either
        // was made: a key blocked here (by this device or a sibling) stays blocked until the
        // user unblocks it here, and an accept that names it does not apply.
        if !accept {
            let held: Vec<(String, Vec<u8>)> = self.decision_keys(&user).into_iter().filter(|k| keys.contains(k)).collect();
            if !held.is_empty() {
                self.apply_reject(&user, &held, at);
            }
            // A key this device has not seen listed for them at all (its directory read is
            // behind the sibling's): the Block waits for it, bounded, like an accept does
            // (review 0.54 L1). A key known here in any other way (accepted, already blocked)
            // is not one this Block can change.
            let unseen: Vec<Vec<u8>> = keys.iter().map(|(_, k)| k.clone()).filter(|k| !self.contact_lists_key(&user, k)).collect();
            if !unseen.is_empty() && (self.keyhold.pending_blocks.len() < MAX_PENDING_BLOCKS || self.keyhold.pending_blocks.contains_key(&user)) {
                let p = self.keyhold.pending_blocks.entry(user).or_insert_with(|| PendingBlock { keys: Vec::new(), at, source });
                for k in unseen {
                    if !p.keys.contains(&k) {
                        p.keys.push(k);
                    }
                }
                if p.keys.len() > MAX_DECISION_KEYS {
                    let extra = p.keys.len() - MAX_DECISION_KEYS;
                    p.keys.drain(..extra); // the oldest named go first
                }
                p.at = p.at.max(at);
            }
            return None;
        }
        if keys.iter().any(|(_, k)| self.key_rejected(&user, k)) {
            return None;
        }
        if self.sibling_accept_matches(&user, &fingerprint, &keys) {
            let accepted = self.take_on_unvouched(&user, &keys);
            self.note_accept(&user, at);
            return (!accepted.is_empty()).then_some(user);
        }
        // Not this device's listing yet: wait for it (bounded, dropped if the sibling goes).
        if self.keyhold.pending_accepts.len() < MAX_PENDING_ACCEPTS || self.keyhold.pending_accepts.contains_key(&user) {
            self.keyhold.pending_accepts.insert(user, PendingAccept { fingerprint, keys, at, source });
        }
        None
    }

    /// A sibling's accept applies here only to exactly the set it accepted: the same live and
    /// held devices (fingerprint), naming exactly the keys held here — none of them blocked.
    fn sibling_accept_matches(&self, user: &str, fingerprint: &str, keys: &[(String, Vec<u8>)]) -> bool {
        let mut held = self.decision_keys(user);
        let mut named = keys.to_vec();
        held.sort();
        named.sort();
        !held.is_empty() && held == named && self.held_fingerprint(user) == fingerprint
    }

    /// The keys of `user` a sibling blocked that wait to be seen here (from a sibling that is
    /// still one of ours).
    pub(super) fn pending_blocked_keys(&self, user: &str) -> Vec<Vec<u8>> {
        match self.keyhold.pending_blocks.get(user) {
            Some(p) if self.siblings.get(&p.source.device) == Some(&p.source.identity) && !self.own_tombstoned(&p.source.identity) => p.keys.clone(),
            _ => Vec::new(),
        }
    }

    /// Has this device seen `key` for `user` in any way: accepted, listed (held), or blocked?
    fn contact_lists_key(&self, user: &str, key: &[u8]) -> bool {
        self.key_rejected(user, key) || self.contacts.get(user).is_some_and(|c| c.vouched.values().chain(c.unvouched.values()).any(|k| k == key))
    }

    /// After `user`'s devices were (re)read: a sibling's Block waiting for a key that is now
    /// listed here, held, takes effect — before anything is said about that key, and before a
    /// pending accept (which a Block always wins over). Returns whether it did.
    pub(super) fn apply_pending_block(&mut self, user: &str) -> bool {
        let Some(p) = self.keyhold.pending_blocks.get(user).cloned() else { return false };
        if self.siblings.get(&p.source.device) != Some(&p.source.identity) || self.own_tombstoned(&p.source.identity) {
            self.keyhold.pending_blocks.remove(user);
            return false;
        }
        let held: Vec<(String, Vec<u8>)> = self.decision_keys(user).into_iter().filter(|(_, k)| p.keys.contains(k)).collect();
        if held.is_empty() {
            return false;
        }
        self.apply_reject(user, &held, p.at);
        // Whatever it named that is still not listed here keeps waiting.
        let still: Vec<Vec<u8>> = p.keys.iter().filter(|k| !self.contact_lists_key(user, k)).cloned().collect();
        if still.is_empty() {
            self.keyhold.pending_blocks.remove(user);
        } else if let Some(e) = self.keyhold.pending_blocks.get_mut(user) {
            e.keys = still;
        }
        true
    }

    /// After `user`'s devices were (re)read: a sibling's accept waiting for exactly this listing
    /// takes effect. Returns whether it did (the caller releases what was held).
    pub(super) fn apply_pending_accept(&mut self, user: &str) -> bool {
        let Some(p) = self.keyhold.pending_accepts.get(user).cloned() else { return false };
        if self.siblings.get(&p.source.device) != Some(&p.source.identity) || self.own_tombstoned(&p.source.identity) {
            self.keyhold.pending_accepts.remove(user);
            return false;
        }
        if p.keys.iter().any(|(_, k)| self.key_rejected(user, k)) {
            self.keyhold.pending_accepts.remove(user);
            return false;
        }
        if !self.sibling_accept_matches(user, &p.fingerprint, &p.keys) {
            return false;
        }
        self.take_on_unvouched(user, &p.keys);
        self.note_accept(user, p.at);
        self.releasable.insert(user.to_string());
        true
    }

    /// Deliver what was held for contacts a sibling's accept released (outside `handle_content`).
    pub(super) async fn release_sibling_accepts(&mut self) {
        let Ok(local) = self.local() else { return };
        let users: Vec<String> = std::mem::take(&mut self.releasable).into_iter().collect();
        for user in users {
            self.release_held(&local, &user).await;
            self.notices.push(SecurityNotice { kind: "key_accepted_elsewhere".into(), user_id: user, device_id: String::new(), at_ms: now_ms(), was_verified: false });
        }
    }

    pub(super) fn keyhold_export(&self) -> Vec<u8> {
        self.keyhold.export()
    }

    /// What the key backup carries of this: the decisions (Blocks, accept times) — never what
    /// was held, and nothing a sibling has yet to confirm.
    pub(super) fn keyhold_for_backup(&self) -> Vec<u8> {
        let decisions = KeyHoldState { rejected: self.keyhold.rejected.clone(), accepted_at: self.keyhold.accepted_at.clone(), ..Default::default() };
        postcard::to_stdvec(&decisions).expect("backup serialization is infallible")
    }
}
