//! Post-quantum mailbox layer: this device's mailbox keys, the mailbox keys it holds for other
//! devices, and the wrap / unwrap around every sealed envelope (docs/SECURITY.md →
//! "Post-quantum mailbox layer"; primitives in `skwod_crypto::mailbox`).
//!
//! **Own keys.** A fresh ML-KEM-1024 key, never derived from anything long-lived. Its private
//! half is on disk before the key is published. A new one is published every [`ROTATION_MS`]; a
//! key that was replaced is kept [`OVERLAP_MS`] more, then deleted from the device. The key
//! backup (sealed under the recovery key, symmetric only) carries the unexpired keys, so a
//! restore can still open what was wrapped to them; it is uploaded again after each new key.
//!
//! Lifetime: the host takes a wrapped deposit only under the device's current key (a wrap to a
//! replaced one is answered "gone" and the sender wraps anew), and keeps undelivered mail
//! [`MAILBOX_RETENTION_MS`]. The last envelope wrapped to a replaced key was therefore deposited
//! before the replacement and expires at most `MAILBOX_RETENTION_MS` after it; [`OVERLAP_MS`]
//! covers that with a day to spare (senders also re-read a key every [`PEER_REFRESH_MS`]). A device that does not rotate
//! (offline, or its host has no mailbox keys) never deletes its current key.
//!
//! **Peers' keys.** A key counts only when BOTH its EC signature (under the identity key this
//! device pinned for that device) and its ML-DSA co-signature (under the PQ key this device
//! anchored for it) verify. Once a device has shown one, it is recorded under its EC identity key
//! and never forgotten: a host that stops serving the key, serves an older one or a forged one
//! changes nothing, and every envelope to that device stays wrapped. When no usable key is left
//! (the anchor changed and the recorded key no longer verifies under it) the send fails; it
//! never falls back to an unwrapped envelope. Only a device that has never shown a valid key is
//! sent to unwrapped (an older app, or an older host).

use std::collections::{BTreeMap, HashMap};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use skwod_crypto::mailbox::{self, MailboxKey, MailboxSecret, Outer};
use skwod_crypto::DeviceAddress;
use zeroize::Zeroize;

use super::{accounts, enc, now_ms, Engine, EngineError};

/// Engine-state section: own mailbox keys and the keys recorded for other devices.
pub(super) const SECTION_MAILBOX: u8 = 0xB2;
/// Magic and layout version in front of the section body.
const SECTION_MAGIC: &[u8; 4] = b"SKMB";
const SECTION_V1: u8 = 1;

/// A new mailbox key is published this often.
pub(super) const ROTATION_MS: u64 = 7 * 24 * 3_600_000;
/// The host's retention of undelivered mail (`MAILBOX_RETENTION_MS` in `server/src/keydir.rs`).
pub(super) const MAILBOX_RETENTION_MS: u64 = 30 * 24 * 3_600_000;
/// How often a sender re-reads a device's mailbox key.
pub(super) const PEER_REFRESH_MS: u64 = 12 * 3_600_000;
/// How long a replaced key's private half is kept (at least 30 days of overlap).
pub(super) const OVERLAP_MS: u64 = MAILBOX_RETENTION_MS + 24 * 3_600_000;
const _: () = assert!(OVERLAP_MS >= MAILBOX_RETENTION_MS + PEER_REFRESH_MS);
/// Least time between two lookups a listing hint can cause.
const HINT_GAP_MS: u64 = 60_000;
/// A record dated further ahead than this is not taken.
const MAX_FUTURE_MS: u64 = 7 * 24 * 3_600_000;
/// After an older host answered "no such route", ask again this much later.
const HOST_RETRY_MS: u64 = 24 * 3_600_000;
/// Peers' keys recorded before room is made (only from devices no longer sent to).
const MAX_PEERS: usize = 8192;
/// In-memory hints and "no key" answers kept.
const MAX_HINTS: usize = 8192;
/// Own keys kept (a weekly rotation with ~31 days of overlap holds about 6).
const MAX_OWN: usize = 16;

/// What a send to a device with a recorded but no longer usable key fails with.
pub const MAILBOX_UNAVAILABLE: &str = "a device needs the latest Skwod before it can receive messages; nothing was sent to it";
/// What a send fails with while THIS device's own stored mailbox section is unreadable and may
/// cover the target. The repair is this device's (`pq_reset_unreadable`), not the other's.
pub const MAILBOX_UNREADABLE: &str = "this device's stored post-quantum state could not be read: repair it in Profile → Encryption before sending to this device";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct OwnKey {
    pub key_id: u32,
    pub created_ms: u64,
    /// The 64-byte ML-KEM seed.
    pub seed: Vec<u8>,
    /// The identity key it was published under (a re-key starts over).
    pub ik: Vec<u8>,
    pub published: bool,
    /// When a newer key was published; deleted [`OVERLAP_MS`] after.
    pub superseded_ms: Option<u64>,
}

impl Drop for OwnKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl OwnKey {
    pub(super) fn secret(&self) -> Option<MailboxSecret> {
        <[u8; 64]>::try_from(self.seed.as_slice()).ok().map(MailboxSecret::from_seed)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct PeerKey {
    pub user_id: String,
    /// The record and both signatures, as verified. Empty when [`Self::usable`] is false.
    pub record: Vec<u8>,
    pub ec_sig: Vec<u8>,
    pub pq_sig: Vec<u8>,
    pub created_ms: u64,
    /// Id of the PQ key the record was verified under.
    pub anchor_id: [u8; 32],
    pub checked_ms: u64,
    /// False once the recorded key stopped verifying under the anchor: sends fail until a
    /// valid key arrives. The entry itself (the "this device wraps" mark) is never dropped.
    pub usable: bool,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct MailboxPersist {
    pub own: Vec<OwnKey>,
    /// EC identity key → the newest valid mailbox key that device has shown.
    pub peers: BTreeMap<Vec<u8>, PeerKey>,
    /// An older host answered "no such route": not before this.
    pub host_retry_at: u64,
}

#[derive(Default)]
pub(super) struct MailboxState {
    pub p: MailboxPersist,
    /// A stored section that did not decode, kept byte for byte (written back as is) until the
    /// user's repair (`pq_reset_unreadable`). While it is set the layer fails closed.
    pub raw: Option<Vec<u8>>,
    /// EC identity key → record hint from the latest listing (in memory).
    pub hints: HashMap<Vec<u8>, String>,
    /// EC identity key → when the host last said it has no key for that device (in memory).
    pub absent: HashMap<Vec<u8>, u64>,
    /// EC identity keys whose latest lookup the host answered with no key at all (in memory).
    /// Tells "the host refused my wrap and has nothing newer" apart from a stale delivery key.
    pub host_none: std::collections::HashSet<Vec<u8>>,
    /// Behave as a build without mailbox keys (interop tests only): publish nothing, wrap nothing.
    pub classical: bool,
    /// Link bundles this run sealed classically (v2) because the new device bound no PQ key
    /// to the code: an older app, or QR pairing (in memory; the one classical link case).
    pub classical_link_bundles: u32,
    /// A new key was published: the key backup (which carries the keys) is out of date.
    pub backup_due: bool,
}

impl MailboxState {
    pub fn export(&self) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.clone();
        }
        let mut out = SECTION_MAGIC.to_vec();
        out.push(SECTION_V1);
        out.extend(postcard::to_stdvec(&self.p).expect("engine state serialization is infallible"));
        out
    }

    /// Absent: nothing yet. Present: must carry this build's magic and version and decode; a
    /// section that does not is kept aside byte for byte (never defaulted, which would drop the
    /// marks that keep envelopes wrapped) and the layer fails closed (`mailbox_unreadable`).
    pub fn import(bytes: Option<&[u8]>) -> Self {
        let Some(bytes) = bytes else { return Self::default() };
        match Self::decode(bytes) {
            Some(p) => Self { p, ..Default::default() },
            None => Self { raw: Some(bytes.to_vec()), ..Default::default() },
        }
    }

    fn decode(bytes: &[u8]) -> Option<MailboxPersist> {
        let body = bytes.strip_prefix(SECTION_MAGIC.as_slice())?.strip_prefix(&[SECTION_V1])?;
        postcard::from_bytes(body).ok()
    }
}

/// What a fetch of a device's mailbox key said.
enum Served {
    /// A record with both signatures.
    Record { record: Vec<u8>, ec_sig: Vec<u8>, pq_sig: Vec<u8> },
    /// The host has none for it (or no such route).
    None,
}

impl Engine {
    // ---- own keys ----

    /// Behave as a build without mailbox keys (interop tests).
    #[doc(hidden)]
    pub fn set_classical_mailbox_for_test(&mut self, on: bool) {
        self.mailbox.classical = on;
    }

    /// Link bundles this run sealed classically (interop tests).
    #[doc(hidden)]
    pub fn classical_link_bundles(&self) -> u32 {
        self.mailbox.classical_link_bundles
    }

    /// Has this device published a mailbox key under its current identity (one it has not
    /// replaced since)?
    pub fn mailbox_key_published(&self) -> bool {
        let ik = self.store.identity_key();
        self.mailbox.p.own.iter().any(|k| k.published && k.superseded_ms.is_none() && k.ik == ik)
    }

    /// Whether a mailbox key was published since the last call: the key backup carries the
    /// mailbox keys, so the app's client uploads it again (`SkwodClient`).
    pub fn take_mailbox_backup_due(&mut self) -> bool {
        std::mem::take(&mut self.mailbox.backup_due)
    }

    /// The upload after a new key did not go through: try again after the next sync.
    pub fn mailbox_backup_still_due(&mut self) {
        self.mailbox.backup_due = true;
    }

    /// Whether the stored mailbox section is set aside (did not decode).
    pub(super) fn mailbox_unreadable(&self) -> bool {
        self.mailbox.raw.is_some()
    }

    /// While the section is set aside: whether `ik` may be marked (it appears in the stored
    /// bytes, or is a device this device sends to).
    pub(super) fn mailbox_unreadable_for(&self, ik: &[u8]) -> bool {
        let Some(raw) = &self.mailbox.raw else { return false };
        ik.is_empty()
            || raw.windows(ik.len()).any(|w| w == ik)
            || self.mailbox_key_in_use(ik)
            || self.store.session_base_keys().into_iter().any(|(peer, _)| self.pinned_identity(&peer).is_some_and(|k| k.as_slice() == ik))
    }

    /// The user's repair of an unreadable section (with `pq_reset_unreadable`): the marks and
    /// keys in it are dropped. Mail wrapped to those keys can no longer be opened.
    pub(super) fn mailbox_reset_unreadable(&mut self) {
        if self.mailbox.raw.take().is_some() {
            self.mailbox.p = MailboxPersist::default();
        }
    }

    /// A send to `peer` failed because its mailbox key could not be confirmed (or the host no
    /// longer takes the one it showed and has no other): never silent. The notice names the
    /// device; the app writes it into the conversation (`device_needs_update`).
    pub(super) fn mailbox_needs_update(&mut self, peer: &DeviceAddress) {
        self.notices.push(super::SecurityNotice { kind: "device_needs_update".into(), user_id: peer.user_id.clone(), device_id: peer.device_id.clone(), at_ms: now_ms(), was_verified: false });
    }

    // ---- key backup ----

    /// What the key backup carries: this device's unexpired mailbox keys (so a restore can still
    /// open what was wrapped to them, and a device restored from a stale backup is not left
    /// with mail it cannot read) and the marks of devices that must only get wrapped envelopes
    /// (so a restore cannot be used to undo them). The backup is sealed under the recovery key
    /// with ChaCha20-Poly1305 (symmetric only).
    pub(super) fn mailbox_backup_section(&self, out: &mut Vec<u8>) {
        if let Some(raw) = &self.mailbox.raw {
            accounts::write_section(out, SECTION_MAILBOX, raw);
            return;
        }
        let copy = MailboxState { p: MailboxPersist { own: self.mailbox.p.own.clone(), peers: self.mailbox.p.peers.clone(), host_retry_at: 0 }, ..Default::default() };
        accounts::write_section(out, SECTION_MAILBOX, &copy.export());
    }

    /// Whether a backup's mailbox section (in `tail`) decodes: a restore refuses a backup whose
    /// present section does not, before anything is replaced.
    pub(super) fn mailbox_backup_readable(tail: &[u8]) -> bool {
        let sections = accounts::read_sections(tail).unwrap_or_default();
        sections.iter().find(|(t, _)| *t == SECTION_MAILBOX).is_none_or(|(_, b)| MailboxState::decode(b).is_some())
    }

    /// The other side of [`Self::mailbox_backup_section`]. Restored keys come back as REPLACED
    /// keys (kept for unwrapping, deleted when their overlap ends; never published again): the
    /// restore publishes a fresh key, dated after all of them. Marks are added, never removed;
    /// nothing held locally is dropped or replaced by an older record.
    pub(super) fn mailbox_apply_backup(&mut self, sections: &[(u8, &[u8])], now: u64) {
        let found = sections.iter().find(|(t, _)| *t == SECTION_MAILBOX).map(|(_, b)| *b);
        // Unreadable sections were refused before anything was replaced (`mailbox_backup_readable`).
        let Some(mut restored) = found.and_then(MailboxState::decode) else { return };
        if self.mailbox.raw.is_some() {
            return; // nothing is merged into state that is set aside
        }
        for mut k in std::mem::take(&mut restored.own) {
            if self.mailbox.p.own.iter().any(|o| o.key_id == k.key_id) {
                continue;
            }
            k.published = true;
            k.superseded_ms = Some(k.superseded_ms.map_or(now, |s| s.min(now)));
            self.mailbox.p.own.push(k);
        }
        for (ik, peer) in std::mem::take(&mut restored.peers) {
            match self.mailbox.p.peers.get(&ik) {
                Some(cur) if !cur.usable || cur.created_ms >= peer.created_ms => {}
                _ => {
                    if self.mailbox.p.peers.len() < MAX_PEERS || self.mailbox.p.peers.contains_key(&ik) {
                        self.mailbox.p.peers.insert(ik, peer);
                    }
                }
            }
        }
        self.mailbox_prune(now);
    }

    /// Delete replaced keys past their overlap, and anything published under another identity.
    pub(super) fn mailbox_prune(&mut self, now: u64) {
        let ik = self.store.identity_key();
        self.mailbox.p.own.retain(|k| k.superseded_ms.is_none_or(|s| now < s.saturating_add(OVERLAP_MS)) && k.ik == ik);
        while self.mailbox.p.own.len() > MAX_OWN {
            let Some(i) = self.mailbox.p.own.iter().enumerate().filter(|(_, k)| k.superseded_ms.is_some()).min_by_key(|(_, k)| k.created_ms).map(|(i, _)| i) else { break };
            self.mailbox.p.own.remove(i);
        }
    }

    /// Publish a mailbox key when there is none under this identity or the newest is a week
    /// old. Needs a host that holds our PQ identity (it checks the co-signature against it).
    /// Called from key maintenance (never by the notification extension); retried next pass.
    pub(super) async fn mailbox_maintain(&mut self, now: u64) -> Result<(), EngineError> {
        self.mailbox_prune(now);
        if self.mailbox.classical || self.mailbox.raw.is_some() || self.passive || !self.pq.id.server_has_key || now < self.mailbox.p.host_retry_at {
            return Ok(());
        }
        let ik = self.store.identity_key();
        let newest = self.mailbox.p.own.iter().filter(|k| k.published && k.superseded_ms.is_none() && k.ik == ik).map(|k| k.created_ms).max();
        if newest.is_some_and(|c| now.saturating_sub(c) < ROTATION_MS) {
            return Ok(());
        }
        let user_id = self.user_id.clone().ok_or(EngineError::NotRegistered)?;
        let device_id = self.local()?.device_id;
        // A key made for an upload that did not complete is offered again (the host may hold it).
        let pending = self.mailbox.p.own.iter().position(|k| !k.published && k.ik == ik);
        let idx = match pending {
            Some(i) => i,
            None => {
                let secret = MailboxSecret::generate();
                let floor = self.mailbox.p.own.iter().map(|k| k.created_ms).max().map_or(0, |c| c + 1);
                let mut key_id: u32 = rand::random();
                while self.mailbox.p.own.iter().any(|k| k.key_id == key_id) {
                    key_id = rand::random();
                }
                self.mailbox.p.own.push(OwnKey { key_id, created_ms: now.max(floor), seed: secret.seed().to_vec(), ik: ik.clone(), published: false, superseded_ms: None });
                // On disk before anyone can be handed the public half.
                self.checkpoint(None)?;
                self.mailbox.p.own.len() - 1
            }
        };
        let k = &self.mailbox.p.own[idx];
        let secret = k.secret().ok_or(EngineError::Protocol("mailbox key"))?;
        let record = secret.record(k.key_id, k.created_ms).encode();
        let ec_sig = self.store.sign_mailbox_key(&user_id, &record)?;
        let pq_sig = self.pq_cosign(&mailbox::key_message(&user_id, &ik, &record)).ok_or(EngineError::Protocol("no post-quantum identity"))?;
        let payload = skwod_crypto::link::op_payload(&[&record, &ec_sig, &pq_sig]);
        let proof = self.device_proof("mailbox-key", &device_id, &payload)?;
        let body = serde_json::json!({ "device_id": device_id, "record": B64.encode(&record), "signature": B64.encode(&ec_sig), "pq_signature": B64.encode(&pq_sig) });
        match self.api.signed(reqwest::Method::POST, "/api/e2ee/devices/mailbox-key", Some(body), &proof).await {
            Ok(_) => {
                let key_id = self.mailbox.p.own[idx].key_id;
                for other in self.mailbox.p.own.iter_mut() {
                    if other.key_id == key_id {
                        other.published = true;
                    } else if other.published && other.superseded_ms.is_none() {
                        other.superseded_ms = Some(now);
                    }
                }
                self.mailbox.backup_due = true;
                Ok(())
            }
            // An older host: no mailbox keys there. Envelopes to this device stay unwrapped.
            Err(crate::client::ClientError::Status { status: 404 | 405, .. }) => {
                self.mailbox.p.host_retry_at = now + HOST_RETRY_MS;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    // ---- receiving ----

    /// The v1 envelope inside a deposited blob: a plain one as is; a wrapped one unwrapped under
    /// the key it names. `None` means drop it: a wrapped envelope that does not open is never
    /// read any other way.
    pub(super) fn mailbox_open(&self, local: &DeviceAddress, bytes: &[u8]) -> Option<Vec<u8>> {
        match mailbox::classify(bytes) {
            Outer::Plain => Some(bytes.to_vec()),
            Outer::Malformed => None,
            Outer::Wrapped { key_id } => {
                let ik = self.store.identity_key();
                let key = self.mailbox.p.own.iter().find(|k| k.key_id == key_id && k.ik == ik)?;
                mailbox::unwrap(&key.secret()?, &local.name().ok()?, &ik, bytes)
            }
        }
    }

    // ---- sending ----

    /// A listing's record hint for a device (`mailbox_key_id`): a newer key to fetch.
    pub(super) fn mailbox_note_listed(&mut self, ec_identity_key: &[u8], hint: Option<&str>) {
        let Some(h) = hint.filter(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit())) else { return };
        if self.mailbox.hints.len() >= MAX_HINTS {
            self.mailbox.hints.clear();
        }
        let h = h.to_ascii_lowercase();
        // A device the host said had no key now lists one: look at the next send. (Listings
        // are fetched at this device's pace, so this costs at most a lookup per listing.)
        if self.mailbox.hints.get(ec_identity_key) != Some(&h) {
            self.mailbox.absent.remove(ec_identity_key);
        }
        self.mailbox.hints.insert(ec_identity_key.to_vec(), h);
    }

    /// The device started a new session with us (a restore, a reinstall under the same
    /// identity): look at its mailbox key again at the next send.
    pub(super) fn mailbox_mark_stale(&mut self, ec_identity_key: &[u8]) {
        if let Some(p) = self.mailbox.p.peers.get_mut(ec_identity_key) {
            p.checked_ms = 0;
        }
        self.mailbox.absent.remove(ec_identity_key);
    }

    /// Is `ik` a key this device sends to (a sibling's, a contact's live device's)?
    fn mailbox_key_in_use(&self, ik: &[u8]) -> bool {
        self.siblings.values().any(|k| k == ik) || self.contacts.values().any(|c| c.live.iter().any(|d| c.vouched.get(d).is_some_and(|k| k == ik)))
    }

    /// Take a served record for `peer` (pinned `pin`) if it verifies under the anchored PQ key
    /// and is not older than the one recorded. Anything else changes nothing.
    pub(super) fn mailbox_take(&mut self, peer: &DeviceAddress, pin: &[u8], served: &serde_json::Value, now: u64) {
        let served = Self::mailbox_parse(served);
        self.mailbox_apply(peer, pin, served, now);
    }

    fn mailbox_parse(v: &serde_json::Value) -> Served {
        let b = |val: &serde_json::Value, max: usize| val.as_str().filter(|s| s.len() <= max.div_ceil(3) * 4).and_then(|s| B64.decode(s).ok());
        match (b(&v["record"], mailbox::RECORD_LEN), b(&v["signature"], 64), b(&v["pq_signature"], skwod_crypto::pq::DSA_SIGNATURE_LEN)) {
            (Some(record), Some(ec_sig), Some(pq_sig)) => Served::Record { record, ec_sig, pq_sig },
            _ => Served::None,
        }
    }

    fn mailbox_apply(&mut self, peer: &DeviceAddress, pin: &[u8], served: Served, now: u64) {
        let record_parts = match served {
            Served::Record { record, ec_sig, pq_sig } => Some((record, ec_sig, pq_sig)),
            Served::None => None,
        };
        if record_parts.is_some() {
            self.mailbox.host_none.remove(pin);
        } else {
            if self.mailbox.host_none.len() >= MAX_HINTS {
                self.mailbox.host_none.clear();
            }
            self.mailbox.host_none.insert(pin.to_vec());
        }
        if let Some(p) = self.mailbox.p.peers.get_mut(pin) {
            p.checked_ms = now; // the recorded key stays unless a newer valid one replaces it
        } else {
            // In memory only, and only a lookup timer: clearing it costs a lookup, never a wrap.
            // "None" waits the full refresh; a record that is not taken (no anchor yet, or it
            // does not verify) is looked at again after the short gap.
            if self.mailbox.absent.len() >= MAX_HINTS {
                self.mailbox.absent.clear();
            }
            let at = if record_parts.is_some() { now.saturating_sub(PEER_REFRESH_MS).saturating_add(HINT_GAP_MS) } else { now };
            self.mailbox.absent.insert(pin.to_vec(), at);
        }
        // The host's silence changes nothing recorded.
        let Some((record, ec_sig, pq_sig)) = record_parts else { return };
        // Only under the PQ key THIS device anchored for the device; never one served with it.
        let Some(anchor) = self.pq_anchor(pin) else { return };
        let Some(key) = mailbox::verify_record(&peer.user_id, pin, &anchor, &record, &ec_sig, &pq_sig) else { return };
        if key.created_ms > now.saturating_add(MAX_FUTURE_MS) {
            return;
        }
        if let Some(p) = self.mailbox.p.peers.get(pin) {
            // Never back to an older key (a usable one); an unusable mark takes any valid key.
            if p.usable && (key.created_ms < p.created_ms || (key.created_ms == p.created_ms && p.record == record)) {
                return;
            }
        } else if self.mailbox.p.peers.len() >= MAX_PEERS {
            // Room is made only from devices this device no longer sends to. Marks of devices
            // in use are never evicted (eviction would be a silent downgrade); their number is
            // bounded by the contact and sibling sets themselves.
            let evictable = self.mailbox.p.peers.iter().filter(|(k, _)| !self.mailbox_key_in_use(k)).min_by_key(|(_, p)| p.checked_ms).map(|(k, _)| k.clone());
            if let Some(k) = evictable {
                self.mailbox.p.peers.remove(&k);
            }
        }
        self.mailbox.absent.remove(pin);
        self.mailbox.p.peers.insert(
            pin.to_vec(),
            PeerKey { user_id: peer.user_id.clone(), record, ec_sig, pq_sig, created_ms: key.created_ms, anchor_id: anchor.id(), checked_ms: now, usable: true },
        );
    }

    /// Whether the recorded key for `pin` needs a fresh look before this send.
    fn mailbox_due(&self, pin: &[u8], now: u64) -> bool {
        // A listing hint (the host's word) makes it look sooner, but never more than once a
        // minute: a host cannot turn every send into a lookup.
        let hinted = self.mailbox.hints.get(pin);
        match self.mailbox.p.peers.get(pin) {
            Some(p) => {
                let age = now.saturating_sub(p.checked_ms);
                !p.usable || age >= PEER_REFRESH_MS || (age >= HINT_GAP_MS && hinted.is_some_and(|h| *h != mailbox::record_hint(&p.record)))
            }
            None => self.mailbox.absent.get(pin).is_none_or(|t| now.saturating_sub(*t) >= if hinted.is_some() { HINT_GAP_MS } else { PEER_REFRESH_MS }),
        }
    }

    /// The recorded key for `pin`, re-checked under the CURRENT anchor when that changed. A key
    /// that no longer verifies is marked unusable (never dropped).
    fn mailbox_usable_key(&mut self, peer: &DeviceAddress, pin: &[u8]) -> Result<Option<MailboxKey>, EngineError> {
        let anchor = self.pq_anchor(pin);
        let Some(p) = self.mailbox.p.peers.get_mut(pin) else { return Ok(None) };
        if !p.usable {
            return Err(EngineError::Protocol(MAILBOX_UNAVAILABLE));
        }
        if let Some(anchor) = anchor.filter(|a| a.id() != p.anchor_id) {
            match mailbox::verify_record(&peer.user_id, pin, &anchor, &p.record, &p.ec_sig, &p.pq_sig) {
                Some(_) => p.anchor_id = anchor.id(),
                None => {
                    *p = PeerKey { usable: false, record: Vec::new(), ec_sig: Vec::new(), pq_sig: Vec::new(), created_ms: 0, checked_ms: 0, ..p.clone() };
                    return Err(EngineError::Protocol(MAILBOX_UNAVAILABLE));
                }
            }
        }
        MailboxKey::decode(&p.record).map(Some).ok_or(EngineError::Protocol(MAILBOX_UNAVAILABLE))
    }

    /// What goes to `peer`'s mailbox for the v1 `envelope`: wrapped whenever the device has
    /// shown a valid mailbox key, unwrapped only when it never has. Fails rather than send
    /// unwrapped to a device that has one.
    pub(super) async fn mailbox_seal(&mut self, peer: &DeviceAddress, envelope: &[u8]) -> Result<Vec<u8>, EngineError> {
        if self.mailbox.classical {
            return Ok(envelope.to_vec());
        }
        let pin = self.pinned_identity(peer).ok_or_else(|| EngineError::IdentityChanged(peer.user_id.clone()))?;
        // Stored marks unreadable: no device that may be marked gets anything (it may only take
        // wrapped mail, and which key is unknown). Unknown devices are sent to as before.
        if self.mailbox_unreadable_for(&pin) {
            return Err(EngineError::Protocol(MAILBOX_UNREADABLE));
        }
        let now = now_ms();
        if self.mailbox_due(&pin, now) {
            let fetched = self.api.get(&format!("/api/e2ee/mailbox-key?user_id={}&device_id={}", enc(&peer.user_id), enc(&peer.device_id))).await;
            match fetched {
                Ok(v) => {
                    // A record for a device whose PQ key is not anchored here yet (it started
                    // the session, so no bundle of its was fetched): anchor it from the host as
                    // `Directory` (checked against its EC binding) so the record can count. A
                    // key that conflicts with what is listed or anchored stops the send.
                    if v["mailbox_key"].is_object() && self.pq_anchor(&pin).is_none() {
                        if let Err(e @ EngineError::IdentityChanged(_)) = self.pq_fetch_identity(peer).await {
                            return Err(e);
                        }
                    }
                    self.mailbox_take(peer, &pin, &v["mailbox_key"], now)
                }
                // No such route (an older host), or not served to us (a bot, which is no contact
                // of the members it answers): "none". With nothing recorded the host's word is
                // all there is either way; a recorded key is kept whatever it says.
                Err(crate::client::ClientError::Status { status: 403..=405, .. }) => self.mailbox_apply(peer, &pin, Served::None, now),
                // Not knowing is not "no key": with one recorded it is used; without, nothing goes.
                Err(e) if !self.mailbox.p.peers.contains_key(&pin) => return Err(e.into()),
                Err(_) => {}
            }
        }
        let Some(key) = self.mailbox_usable_key(peer, &pin)? else { return Ok(envelope.to_vec()) };
        let wrapped = mailbox::wrap(&peer.name()?, &pin, &key, envelope);
        if wrapped.len() > super::MAX_WIRE_ENVELOPE {
            return Err(EngineError::Protocol(super::TOO_LARGE));
        }
        Ok(wrapped)
    }
}
