//! Hybrid post-quantum device identity: this device's PQ key, the PQ keys it has anchored for
//! other devices, enrollment, and the hybrid checks (docs/SECURITY.md → "Post-quantum device
//! identity"; primitives in `skwod_crypto::pq`).
//!
//! **Anchors.** A peer's PQ key is trusted only through an anchor, never through an EC signature:
//!
//! | source | how |
//! |---|---|
//! | `Verified` | the user compared the v3 safety number (it covers PQ keys) |
//! | `Code` | the key's id was inside a link / pairing / bot-setup code MAC |
//! | `Session` | announced inside a session that already existed when this device got its PQ key, or one this device started on a prekey whose PQ co-signature verified under an anchor |
//! | `Directory` | first seen in the host's data (trust on first use) |
//!
//! A stronger source upgrades an anchor; nothing replaces an anchored key. A device with an
//! anchored PQ key never goes back to EC-only: its EC-only signatures and EC-only prekeys are
//! refused (`skwod_crypto::pq::Verdict::Invalid`).
//!
//! **Rollout.** Classical (EC-only) peers are accepted while [`PQ_REQUIRED`] is false; the apps
//! show them as needing an update.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use skwod_crypto::pq::{self, PqPublic, PqSecret, Verdict};
use skwod_crypto::DeviceAddress;
use zeroize::Zeroize;

use super::{accounts, enc, now_ms, Content, Engine, EngineError};

/// Engine-state section: this device's PQ identity and enrollment bookkeeping.
pub(super) const SECTION_PQ_IDENTITY: u8 = 0xAF;
/// Engine-state section: the PQ keys anchored for other devices.
pub(super) const SECTION_PQ_ANCHORS: u8 = 0xAD;

/// The hard cutover: when true, classical (EC-only) peers are refused. False in this release;
/// turned on only in a later build, after every app with PQ identity has been approved.
pub const PQ_REQUIRED: bool = false;

// ---- anchors: one slot per device ----
//
// `anchors.anchors` holds ONE slot per device (keyed by its EC identity key), and a slot holds
// that device's anchored PQ key and, inside it, any conflicting offer. Its size is bounded by
// structure, not by eviction: a slot exists only for a device of this account or of a contact
// (listed, or being linked here), at most `MAX_SLOTS_PER_USER` per account, so it grows only
// with the people this device actually knows. Nothing is ever evicted across accounts.
//
// - Tiers: Verified > Code > Session > Directory. A stronger source may replace a Directory
//   slot's key for the same device.
// - A device past its account's limit, or of an unknown account, is not anchored: the caller
//   gets `AnchorOutcome::Refused`, which always fails closed (a mismatch / IdentityChanged),
//   never success and never a silent drop.
// - Pruning (maintenance, and an account at its limit): only the Directory slot of a device its
//   account no longer lists. A device that PROVED something (vouched for by its account, PQ
//   prekeys confirmed, or anchored from a session, a link code or a compared number) shrinks
//   to a tombstone (with its flags), so listing it again never makes it classical; tombstones
//   are never evicted, and are bounded by what the account's owner signed. A host-only entry
//   (none of those) is just dropped, and to make room for a new device of the same account the
//   oldest host-only slot of that account goes first. Past that, the account's new devices are
//   refused (`PQ_TABLE_FULL`): fail closed for that account alone, until the user resets that
//   contact's keys (`pq_reset_contact`). A slot or tombstone is otherwise deleted only for a
//   device its owner removed (a signed removal). Nothing the host says removes or weakens a
//   requirement the account's owner or the device proved. A Session, Code or Verified slot
//   is never pruned or shrunk.
// - The conflict lives in the slot: it needs no room of its own and is never lost.
const MAX_SLOTS_PER_USER: usize = 16;
/// Slots and tombstones together, per account. Nothing is evicted to stay under it: past it,
/// that account's new devices are refused (`PQ_TABLE_FULL`).
const MAX_ENTRIES_PER_USER: usize = 64;
/// The error for a device that cannot be anchored (an account at its device limit).
pub const PQ_TABLE_FULL: &str = "this contact has more devices than can be checked: reset this contact's security keys to message their new devices";
/// Sessions remembered as pre-existing / started on a verified bundle.
const MAX_SESSIONS: usize = 8192;
/// How often the same peer is sent our PQ identity again until it acknowledges it.
const ANNOUNCE_GAP_MS: i64 = 6 * 3_600_000;
/// Announcements per maintenance pass.
const ANNOUNCE_PER_PASS: usize = 64;

/// How a peer's PQ key came to be trusted here (weakest first).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AnchorSource {
    Directory,
    Session,
    Code,
    Verified,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct PqAnchor {
    pub user_id: String,
    /// Encoded `PqPublic`.
    pub pq: Vec<u8>,
    pub source: AnchorSource,
    pub at: i64,
    /// What the device said (`PQF_*`), only ever added to for this EC identity key, whatever
    /// happens to the PQ key. `PQF_PREKEYS`: its host holds PQ co-signatures for its prekeys,
    /// so an EC-only prekey bundle for it is refused.
    pub flags: u8,
    /// A different key someone offered for this device (bound to it); the anchor stays until
    /// the user decides.
    pub conflict: Option<PqConflict>,
}

/// The slot layout of section version 1 (frozen; read only to migrate).
#[derive(Clone, Serialize, Deserialize)]
struct PqAnchorV1 {
    user_id: String,
    pq: Vec<u8>,
    source: AnchorSource,
    at: i64,
    flags: u8,
}

/// What is kept of a device's slot once its account no longer lists it: that it had a PQ key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct PqTomb {
    pub user_id: String,
    /// The flags the slot carried (`PQF_PREKEYS`: its bundles must be co-signed).
    pub flags: u8,
    pub at: i64,
}

/// The anchors section of version 1 (frozen; read only to migrate).
#[derive(Clone, Serialize, Deserialize)]
struct PqAnchorsV1 {
    anchors: BTreeMap<Vec<u8>, PqAnchorV1>,
    conflicts: BTreeMap<Vec<u8>, PqConflict>,
    legacy: LegacySets,
}

impl PqAnchorsV1 {
    /// Each conflict moves into its device's slot. A conflict whose anchor is gone keeps a slot
    /// with no usable key, so nothing EC-only or unverified is taken from that device until the
    /// user decides (fail closed).
    fn migrate(self) -> PqAnchors {
        let mut conflicts = self.conflicts;
        let mut anchors: BTreeMap<Vec<u8>, PqAnchor> = self
            .anchors
            .into_iter()
            .map(|(ik, a)| {
                let conflict = conflicts.remove(&ik);
                (ik, PqAnchor { user_id: a.user_id, pq: a.pq, source: a.source, at: a.at, flags: a.flags, conflict })
            })
            .collect();
        for (ik, c) in conflicts {
            let slot = PqAnchor { user_id: c.user_id.clone(), pq: Vec::new(), source: c.source, at: c.at, flags: c.flags, conflict: Some(c) };
            anchors.insert(ik, slot);
        }
        PqAnchors { anchors, tombs: BTreeMap::new(), legacy: self.legacy }
    }
}

/// The device's prekeys on its host carry PQ co-signatures.
pub const PQF_PREKEYS: u8 = 1;

/// Layout version byte in front of each persisted PQ section.
///
/// These sections are new with this feature: no released build ever wrote them (only earlier,
/// unreleased commits of the same change), so there is no older layout to read. The prefix is
/// a magic value plus a version so that no other encoding can be mistaken for one.
const SECTION_MAGIC: [u8; 3] = *b"SPQ";
const SECTION_V1: u8 = 1;
/// The anchors section's current layout (2: the conflict inside the slot).
const SECTION_ANCHORS_V2: u8 = 2;
/// Signer EC identity key → remembered record hash → when it was accepted.
pub(super) type LegacySets = BTreeMap<Vec<u8>, BTreeMap<[u8; 32], i64>>;
/// While stored PQ state is unreadable: what the guarded actions answer.
pub const PQ_UNREADABLE: &str = "stored post-quantum state could not be read: new devices and key changes are refused until it is repaired";
/// A classical safety number for a contact this device holds post-quantum keys for.
pub const PQ_NUMBER_REQUIRED: &str = "this contact has post-quantum keys: compare the post-quantum safety number";
/// A backup whose PQ sections do not decode is not restored.
pub const PQ_BACKUP_UNREADABLE: &str = "this backup's post-quantum state could not be read";
/// Bound on remembered pre-anchor record hashes per signer.
const MAX_LEGACY_PER_SIGNER: usize = 512;

/// A different PQ key offered, with a valid binding, for an anchored device. Only ever
/// recorded from a bound key (never from a bare id in a listing).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct PqConflict {
    pub user_id: String,
    pub offered_id: [u8; 32],
    pub at: i64,
    /// The offered key (encoded `PqPublic`) and how it arrived.
    pub offered: Vec<u8>,
    pub source: AnchorSource,
    /// The flags declared (or shown, by verified bundle co-signatures) with the offered key.
    pub flags: u8,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct PqIdentityState {
    pub seed: Option<[u8; 32]>,
    pub created_at: i64,
    /// The host accepted our PQ key (`/devices/pq-identity`).
    pub server_has_key: bool,
    /// Our current prekeys on the host carry PQ co-signatures.
    pub prekeys_signed: bool,
    /// Peer address → the flags it acknowledged for our current key.
    pub acked: BTreeMap<String, u8>,
    /// Peer address → when we last sent it our PQ identity.
    pub announced_at: BTreeMap<String, i64>,
    /// Peer address → base key of each session that existed when this device got its PQ key.
    pub pre_pq_sessions: BTreeMap<String, Vec<u8>>,
    /// Peer address → base key of each session this device started on a prekey bundle whose PQ
    /// co-signatures verified under an anchor (responder-authenticated).
    pub initiated: BTreeMap<String, Vec<u8>>,
}

impl Drop for PqIdentityState {
    fn drop(&mut self) {
        if let Some(seed) = self.seed.as_mut() {
            seed.zeroize();
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct PqAnchors {
    /// EC identity key → the device's slot (anchor and any conflicting offer).
    pub anchors: BTreeMap<Vec<u8>, PqAnchor>,
    /// EC identity key → tombstone of a slot whose device is no longer listed.
    pub tombs: BTreeMap<Vec<u8>, PqTomb>,
    /// Signer EC identity key → hashes of its records (`pq::record_hash`) this device accepted on
    /// their EC signature alone while the signer had only a first-use anchor, with when: the
    /// only EC-only records still accepted from it once it is strongly anchored.
    pub legacy: LegacySets,
}

#[derive(Default)]
pub(super) struct PqState {
    pub id: PqIdentityState,
    pub anchors: PqAnchors,
    /// Records accepted EC-only during this run (verification runs on `&self`); merged into
    /// `anchors.legacy` at export and at maintenance, never dropped.
    pub legacy_new: std::sync::Mutex<LegacySets>,
    /// A present PQ section that did not decode, kept byte for byte (and written back as it
    /// was). While set, that part of the PQ state is off: no PQ identity is made or used
    /// (identity), or no anchor is added, upgraded or replaced (anchors). Nothing else in the
    /// device state is affected. `pq_status().unreadable` reports it.
    pub identity_raw: Option<Vec<u8>>,
    pub anchors_raw: Option<Vec<u8>>,
    /// EC identity key → PQ key id the directory lists for it (this run only).
    pub listed: HashMap<Vec<u8>, [u8; 32]>,
    /// EC identity key of a listed device → the PQ co-signature of its link signature.
    pub listed_link_pq: HashMap<Vec<u8>, Vec<u8>>,
    /// The linker's PQ co-signature of this device's link, for the registration that follows.
    pub pending_link_pq: Option<Vec<u8>>,
    /// The linker's identity key while this device completes a link (this run only): it is a
    /// device of this account before it is a sibling here. `(user_id, identity key)`, the
    /// last few only.
    pub linking: Vec<(String, Vec<u8>)>,
    /// This run, the host answered the enrollment that it has no such route (404/405): an
    /// older host. Only that answer, never a failure or a refusal, counts.
    pub host_without_pq: bool,
    /// Stored records this device co-signed after the fact this run (`pq_cosign_stored`).
    pub cosigned_records: std::collections::BTreeSet<String>,
    /// Behave as a build from before post-quantum identities (interop tests only): no PQ
    /// identity is made.
    pub classical_build: bool,
}

impl PqState {
    fn versioned<T: Serialize>(v: &T) -> Vec<u8> {
        Self::versioned_as(SECTION_V1, v)
    }

    fn versioned_as<T: Serialize>(version: u8, v: &T) -> Vec<u8> {
        let mut out = SECTION_MAGIC.to_vec();
        out.push(version);
        out.extend(postcard::to_stdvec(v).expect("engine state serialization is infallible"));
        out
    }

    /// `Ok(None)`: absent. `Err(())`: present but not a layout this build reads.
    fn decode<T: serde::de::DeserializeOwned>(bytes: Option<&[u8]>) -> Result<Option<T>, ()> {
        let Some(bytes) = bytes else { return Ok(None) };
        match bytes.strip_prefix(&SECTION_MAGIC) {
            Some([SECTION_V1, rest @ ..]) => postcard::from_bytes(rest).map(Some).map_err(|_| ()),
            _ => Err(()),
        }
    }

    pub fn export_identity(&self) -> Vec<u8> {
        match &self.identity_raw {
            Some(raw) => raw.clone(),
            None => Self::versioned(&self.id),
        }
    }

    pub fn export_anchors(&self) -> Vec<u8> {
        if let Some(raw) = &self.anchors_raw {
            return raw.clone();
        }
        let pending = self.legacy_new.lock().map(|v| v.clone()).unwrap_or_default();
        if pending.is_empty() {
            return Self::versioned_as(SECTION_ANCHORS_V2, &self.anchors);
        }
        let mut anchors = self.anchors.clone();
        Self::merge_legacy(&mut anchors, pending, None);
        Self::versioned_as(SECTION_ANCHORS_V2, &anchors)
    }

    #[cfg(test)]
    pub fn v1_anchors_for_test(anchors: Vec<(Vec<u8>, String, Vec<u8>)>, conflicts: Vec<(Vec<u8>, PqConflict)>) -> Vec<u8> {
        let v1 = PqAnchorsV1 {
            anchors: anchors.into_iter().map(|(ik, user_id, pq)| (ik, PqAnchorV1 { user_id, pq, source: AnchorSource::Session, at: 1, flags: 0 })).collect(),
            conflicts: conflicts.into_iter().collect(),
            legacy: LegacySets::new(),
        };
        Self::versioned_as(SECTION_V1, &v1)
    }

    /// The anchors section: version 2, or version 1 migrated. `Err(())`: unreadable.
    fn decode_anchors(bytes: Option<&[u8]>) -> Result<Option<PqAnchors>, ()> {
        let Some(bytes) = bytes else { return Ok(None) };
        match bytes.strip_prefix(&SECTION_MAGIC) {
            Some([SECTION_ANCHORS_V2, rest @ ..]) => postcard::from_bytes(rest).map(Some).map_err(|_| ()),
            Some([SECTION_V1, rest @ ..]) => postcard::from_bytes::<PqAnchorsV1>(rest).map(|v1| Some(v1.migrate())).map_err(|_| ()),
            _ => Err(()),
        }
    }

    /// Merge `add` into the persisted per-signer sets, each bounded. A signer's oldest entries
    /// go first, and never those of a signer that is strongly anchored now.
    fn merge_legacy(anchors: &mut PqAnchors, add: LegacySets, own_ik: Option<&[u8]>) {
        for (signer, hashes) in add {
            let strong = own_ik == Some(signer.as_slice()) || anchors.anchors.get(&signer).is_some_and(|a| a.source >= AnchorSource::Session);
            let set = anchors.legacy.entry(signer).or_default();
            for (h, t) in hashes {
                if set.len() >= MAX_LEGACY_PER_SIGNER && !set.contains_key(&h) {
                    if strong {
                        break;
                    }
                    if let Some(oldest) = set.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k) {
                        set.remove(&oldest);
                    }
                }
                set.entry(h).or_insert(t);
            }
        }
        anchors.legacy.retain(|_, set| !set.is_empty());
    }

    /// Never fails: a present section that does not decode is kept as raw bytes and that part
    /// of the PQ state is switched off (see `identity_raw` / `anchors_raw`).
    pub fn import(identity: Option<&[u8]>, anchors: Option<&[u8]>) -> Self {
        let mut st = Self::default();
        match Self::decode::<PqIdentityState>(identity) {
            Ok(id) => st.id = id.unwrap_or_default(),
            Err(()) => st.identity_raw = identity.map(<[u8]>::to_vec),
        }
        match Self::decode_anchors(anchors) {
            Ok(a) => st.anchors = a.unwrap_or_default(),
            Err(()) => st.anchors_raw = anchors.map(<[u8]>::to_vec),
        }
        st
    }

    /// Whether `signer` signed this exact record and this device took it before the signer was
    /// strongly anchored.
    fn is_legacy(&self, signer: &[u8], hash: &[u8; 32]) -> bool {
        self.anchors.legacy.get(signer).is_some_and(|s| s.contains_key(hash)) || self.legacy_new.lock().is_ok_and(|m| m.get(signer).is_some_and(|s| s.contains_key(hash)))
    }

    /// Remember a record accepted EC-only. Only for a signer that has an anchor (a first-use
    /// one; strongly anchored signers never get here) or for this device itself before it has
    /// a PQ identity.
    fn note_legacy(&self, signer: &[u8], hash: [u8; 32], own: bool) {
        if !(own || self.anchors.anchors.contains_key(signer)) || self.is_legacy(signer, &hash) {
            return;
        }
        if let Ok(mut m) = self.legacy_new.lock() {
            let set = m.entry(signer.to_vec()).or_default();
            if set.len() >= MAX_LEGACY_PER_SIGNER {
                if let Some(oldest) = set.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k) {
                    set.remove(&oldest);
                }
            }
            set.insert(hash, now_ms() as i64);
        }
    }
}

/// A device's PQ trust as the apps show it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqTrust {
    /// No PQ key known for it: an older app (or an older host). Shown as "update required".
    Classical,
    /// A PQ key is anchored, but not through a safety-number comparison.
    NotVerified,
    /// The PQ key was confirmed with the v3 safety number.
    Verified,
    /// Someone offered a different PQ key for a device whose key is anchored: not used for new
    /// sessions until the user decides.
    Mismatch,
}

/// This device's own PQ status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqStatus {
    pub enrolled: bool,
    pub pq_id_hex: String,
    pub fingerprint: String,
    pub server_has_key: bool,
    pub prekeys_signed: bool,
    /// Stored PQ state could not be read: post-quantum protection is off on this device (or no
    /// key is newly trusted) until it is repaired. Everything else works as before.
    pub unreadable: bool,
}

/// One device of a contact (or a sibling) and its PQ state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicePq {
    pub device_id: String,
    pub state: PqTrust,
    pub source: Option<AnchorSource>,
    pub fingerprint: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum AnchorOutcome {
    New,
    Upgraded,
    Same,
    /// A `Directory`-only anchor was replaced by a key from a stronger source.
    Replaced,
    Conflict,
    /// At a cap with nothing evictable (only first-use anchors ever are): not anchored.
    Refused,
}

impl Engine {
    // ---- this device ----

    /// This device's PQ identity, created on first use. Creating it records which sessions
    /// already exist: only those count as `Session` anchors for what peers announce later.
    /// This device's PQ identity, made on first use. `None` while the persisted identity
    /// section is unreadable: a new one is never made over it.
    pub(super) fn pq_secret(&mut self) -> Option<PqSecret> {
        if self.pq.identity_raw.is_some() || self.pq.classical_build {
            return None;
        }
        if let Some(seed) = self.pq.id.seed {
            return Some(PqSecret::from_seed(seed));
        }
        let secret = PqSecret::generate();
        self.pq.id.seed = Some(*secret.seed());
        self.pq.id.created_at = now_ms() as i64;
        self.pq.id.pre_pq_sessions =
            self.store.session_base_keys().into_iter().filter_map(|(a, k)| Some((a.name().ok()?, k))).take(MAX_SESSIONS).collect();
        Some(secret)
    }

    /// Our PQ public key (creating the identity if needed); `None` while it is unreadable.
    pub fn pq_public(&mut self) -> Option<PqPublic> {
        self.pq_secret().map(|s| s.public())
    }

    /// Our PQ status for the apps.
    pub fn pq_status(&self) -> PqStatus {
        let public = self.pq.id.seed.map(|s| PqSecret::from_seed(s).public());
        PqStatus {
            enrolled: public.is_some(),
            pq_id_hex: public.as_ref().map(PqPublic::id_hex).unwrap_or_default(),
            fingerprint: public.as_ref().map(pq::pq_fingerprint).unwrap_or_default(),
            server_has_key: self.pq.id.server_has_key,
            prekeys_signed: self.pq.id.prekeys_signed,
            unreadable: self.pq.identity_raw.is_some() || self.pq.anchors_raw.is_some() || self.host_pq_unreadable() || self.mailbox_unreadable() || self.spq_unreadable() || self.cc_unreadable(),
        }
    }

    /// What we may claim about ourselves (`PQF_*`).
    fn pq_flags(&self) -> u8 {
        let mut f = 0;
        if self.pq.id.server_has_key && self.pq.id.prekeys_signed {
            f |= PQF_PREKEYS;
        }
        f
    }

    /// Move the record hashes noted during verification into the persisted set.
    pub(super) fn pq_fold_legacy(&mut self) {
        if self.pq.anchors_raw.is_some() {
            return;
        }
        let pending = self.pq.legacy_new.get_mut().map(std::mem::take).unwrap_or_default();
        let own = self.store.identity_key();
        PqState::merge_legacy(&mut self.pq.anchors, pending, Some(&own));
        // Sets of signers no longer anchored at all go (nothing of theirs is enforced).
        let anchors = &self.pq.anchors.anchors;
        self.pq.anchors.legacy.retain(|signer, _| *signer == own || anchors.contains_key(signer));
    }

    /// The ML-DSA twin of an EC signature we just made over `message`, if we have a PQ identity.
    pub(super) fn pq_cosign(&mut self, message: &[u8]) -> Option<Vec<u8>> {
        self.pq.id.seed?;
        let ik = self.store.identity_key();
        Some(self.pq_secret()?.cosign(message, &ik))
    }

    /// The ML-DSA co-signature (base64) of a device operation this device is signing with its
    /// identity key (`skwod_crypto::link::device_op_message`), if it has a PQ identity.
    pub(super) fn pq_device_op_cosign(&self, op: &str, user_id: &str, target: &str, ts: u64, payload: &[u8]) -> Option<String> {
        if self.pq.identity_raw.is_some() {
            return None;
        }
        let seed = self.pq.id.seed?;
        let m = skwod_crypto::link::device_op_message(op, user_id, target, ts, payload);
        Some(B64.encode(PqSecret::from_seed(seed).cosign(&m, &self.store.identity_key())))
    }

    /// The same, base64, for a JSON field.
    /// Behave as a build from before post-quantum identities, session proofs and channel
    /// checkpoints (interop tests only). Set before `register`.
    #[doc(hidden)]
    pub fn set_classical_build_for_test(&mut self) {
        self.pq.classical_build = true;
        self.set_session_proofs_off_for_test(true);
        self.set_channel_checkpoints_off_for_test(true);
        self.set_classical_mailbox_for_test(true);
    }

    pub(super) fn pq_cosign_b64(&mut self, message: &[u8]) -> Option<String> {
        self.pq_cosign(message).map(|s| B64.encode(s))
    }

    /// A record this device signed before it had a PQ key, as the host lists it with no
    /// `pq_signature`: co-sign exactly its message where the host keeps it
    /// (`POST /api/pq/cosign-record`; `ids` names the record). Once per record per run, a few
    /// per call, best effort (an older host answers 404 and nothing changes).
    pub(super) async fn pq_cosign_stored(&mut self, kind: &str, key: &str, mut ids: serde_json::Value, message: &[u8]) {
        if self.pq.id.seed.is_none() || self.pq.cosigned_records.len() >= 4096 || !self.pq.cosigned_records.insert(format!("{kind}|{key}")) {
            return;
        }
        let Some(sig) = self.pq_cosign_b64(message) else { return };
        ids["kind"] = serde_json::json!(kind);
        ids["pq_signature"] = serde_json::json!(sig);
        let _ = self.api.post("/api/pq/cosign-record", ids).await;
    }

    /// Member approvals in `approvals` (the host's list for `server_id`) this device signed
    /// before it had a PQ key, that the host keeps without a co-signature. With EC taken as
    /// broken a record that verifies under this device's EC key proves nothing, so only what
    /// this device's own state says it did is co-signed: an approval of someone this device
    /// accepts as let in by this account, dated before this device's PQ key existed.
    pub(super) async fn pq_cosign_own_approvals(&mut self, server_id: &str, approvals: &serde_json::Value) {
        let (Ok(local), true) = (self.local(), self.pq.id.seed.is_some()) else { return };
        let enrolled = self.pq.id.created_at;
        let Some(roster) = self.rosters.get(server_id) else { return };
        let mine: Vec<(String, i64)> = approvals
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["approver_user_id"].as_str() == Some(local.user_id.as_str()) && a["approver_device_id"].as_str() == Some(local.device_id.as_str()))
            .filter(|a| a["pq_signature"].as_str().is_none_or(str::is_empty))
            .filter_map(|a| Some((a["user_id"].as_str()?.to_string(), a["ts"].as_i64()?)))
            .filter(|(user, ts)| *ts > 0 && *ts <= enrolled && roster.members.contains(user) && roster.approved_by.get(user) == Some(&local.user_id))
            .take(8)
            .collect();
        for (user, ts) in mine {
            let msg = skwod_crypto::link::member_approval_message(server_id, &user, &local.user_id, ts);
            self.pq_cosign_stored("member_approval", &format!("{server_id}|{user}|{ts}"), serde_json::json!({ "server_id": server_id, "user_id": user }), &msg).await;
        }
    }

    /// A bot approval this device signed as the bot's creator before it had a PQ key, that the
    /// host keeps without a co-signature: co-signed only when it is exactly the approval this
    /// device verified and holds for the bot.
    pub(super) async fn pq_cosign_own_bot_approval(&mut self, server_id: &str, bot: &str, creator: &str, v: &serde_json::Value) {
        let (Ok(local), true) = (self.local(), self.pq.id.seed.is_some()) else { return };
        if creator != local.user_id || v["device_id"].as_str() != Some(local.device_id.as_str()) || !v["pq_signature"].as_str().is_none_or(str::is_empty) {
            return;
        }
        let Some(held) = self.bots.approvals.get(bot) else { return };
        let a = (|| {
            Some(skwod_crypto::bot::BotApproval {
                v: u8::try_from(v["v"].as_u64()?).ok()?,
                server_id: server_id.to_string(),
                bot_user_id: bot.to_string(),
                creator_user_id: creator.to_string(),
                bot_identity_key: B64.decode(v["bot_identity_key"].as_str()?).ok()?,
                channel_ids: v["channel_ids"].as_array()?.iter().take(skwod_crypto::bot::MAX_BOT_CHANNELS + 1).map(|c| c.as_str().map(str::to_string)).collect::<Option<_>>()?,
                permissions: u32::try_from(v["permissions"].as_u64()?).ok()?,
                seq: v["seq"].as_u64()?,
                at: v["at"].as_i64()?,
                device_id: local.device_id.clone(),
            })
        })();
        let Some(a) = a else { return };
        let same = held.server_id == server_id
            && held.creator_id == local.user_id
            && held.creator_device == local.device_id
            && held.bot_identity_key == a.bot_identity_key
            && held.channels == a.channel_ids
            && held.permissions == a.permissions
            && held.seq == a.seq;
        if same && a.at <= self.pq.id.created_at {
            let key = format!("{bot}|{}", a.seq);
            self.pq_cosign_stored("bot_approval", &key, serde_json::json!({ "bot_id": bot }), &a.message()).await;
        }
    }

    /// Owner statements in `rows` (as the host served them for `server_id`) this device signed
    /// before it had a PQ key, that the host keeps without a co-signature. Only the `bots`
    /// statement, and only when it is exactly the one this device holds as the newest (other
    /// kinds are not kept here in a form to compare with; they get a co-signature when next
    /// made).
    pub(super) async fn pq_cosign_own_statements(&mut self, server_id: &str, rows: &[serde_json::Value]) {
        let (Ok(local), true) = (self.local(), self.pq.id.seed.is_some()) else { return };
        if self.trusted_owner(server_id) != Some(&local.user_id) {
            return;
        }
        let Some(&(held_seq, held_on)) = self.bots.statements.get(server_id) else { return };
        let enrolled = self.pq.id.created_at;
        let st = rows
            .iter()
            .filter(|r| r["device_id"].as_str() == Some(local.device_id.as_str()) && r["pq_signature"].as_str().is_none_or(str::is_empty))
            .find_map(|r| {
                let st = skwod_crypto::link::OwnerStatement {
                    v: skwod_crypto::link::OWNER_STATEMENT_V1,
                    kind: r["kind"].as_str()?.to_string(),
                    server_id: server_id.to_string(),
                    object: r["object"].as_str()?.to_string(),
                    body: r["body"].as_str()?.to_string(),
                    seq: r["seq"].as_u64()?,
                    at: r["at"].as_i64()?,
                    device_id: local.device_id.clone(),
                };
                let ours = st.kind == skwod_crypto::bot::STATEMENT_BOTS
                    && st.seq == held_seq
                    && skwod_crypto::bot::parse_bots_body(&st.body) == Some(held_on)
                    && st.at <= enrolled;
                ours.then_some(st)
            });
        if let Some(st) = st {
            let key = format!("{server_id}|{}|{}|{}", st.kind, st.object, st.seq);
            self.pq_cosign_stored("owner_statement", &key, serde_json::json!({ "server_id": server_id, "statement_kind": st.kind, "object": st.object }), &st.message()).await;
        }
    }

    /// Add PQ co-signatures to a prekey upload body: `signed_prekey` / `last_resort_kyber_prekey`
    /// get `pq_signature`; one-time Kyber keys get `pq_index` + `pq_path` under a co-signed
    /// `kyber_batch`. A device without a PQ identity uploads exactly what it did before.
    pub(super) fn pq_sign_prekeys(&mut self, body: &mut serde_json::Value) {
        if self.pq.id.seed.is_none() {
            return;
        }
        for field in ["signed_prekey", "last_resort_kyber_prekey"] {
            if let Some(public) = body[field]["public"].as_str().and_then(|s| B64.decode(s).ok()) {
                if let Some(sig) = self.pq_cosign_b64(&public) {
                    body[field]["pq_signature"] = serde_json::Value::String(sig);
                }
            }
        }
        let leaves: Vec<[u8; 32]> = body["one_time_kyber_prekeys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| Some(pq::kyber_leaf(k["id"].as_u64().and_then(|n| u32::try_from(n).ok())?, &B64.decode(k["public"].as_str()?).ok()?)))
            .collect();
        let count = body["one_time_kyber_prekeys"].as_array().map_or(0, Vec::len);
        if leaves.is_empty() || leaves.len() != count || count as u32 > pq::MAX_KYBER_BATCH {
            return;
        }
        let root = pq::kyber_batch_root(&leaves).expect("non-empty");
        let Some(sig) = self.pq_cosign_b64(&pq::kyber_batch_message(&root, count as u32)) else { return };
        if let Some(keys) = body["one_time_kyber_prekeys"].as_array_mut() {
            for (i, k) in keys.iter_mut().enumerate() {
                let path = pq::kyber_batch_path(&leaves, i).expect("index in range");
                k["pq_index"] = serde_json::json!(i as u32);
                k["pq_path"] = serde_json::json!(path.iter().map(|h| B64.encode(h)).collect::<Vec<_>>());
            }
        }
        body["kyber_batch"] = serde_json::json!({ "root": B64.encode(root), "count": count as u32, "pq_signature": sig });
    }

    // ---- anchors ----

    /// The PQ key anchored for the device with EC identity key `ec_identity_key`.
    pub(super) fn pq_anchor(&self, ec_identity_key: &[u8]) -> Option<PqPublic> {
        self.pq.anchors.anchors.get(ec_identity_key).and_then(|a| PqPublic::decode(&a.pq))
    }

    /// Record `key` (whose binding the caller verified) for `ec_identity_key`. A different key
    /// replaces only a `Directory` anchor, and only when it comes from a stronger source;
    /// otherwise it is recorded as a conflict and the anchor stays.
    #[must_use]
    pub(super) fn pq_anchor_key(&mut self, user_id: &str, ec_identity_key: &[u8], key: &PqPublic, source: AnchorSource, flags: u8) -> AnchorOutcome {
        // Stored anchors unreadable: nothing is newly trusted, upgraded or replaced.
        if self.pq.anchors_raw.is_some() {
            return AnchorOutcome::Refused;
        }
        let now = now_ms() as i64;
        let Some(a) = self.pq.anchors.anchors.get_mut(ec_identity_key) else {
            if !self.pq_slot_admissible(user_id, ec_identity_key) {
                return AnchorOutcome::Refused;
            }
            // A device listed again takes back the flags it had.
            let flags = flags | self.pq.anchors.tombs.remove(ec_identity_key).map_or(0, |t| t.flags);
            let slot = PqAnchor { user_id: user_id.to_string(), pq: key.as_bytes().to_vec(), source, at: now, flags, conflict: None };
            self.pq.anchors.anchors.insert(ec_identity_key.to_vec(), slot);
            return AnchorOutcome::New;
        };
        // A slot belongs to one account: another account's claim on the same device key is a
        // conflict, never a takeover.
        if a.pq != key.as_bytes() || a.user_id != user_id {
            if a.user_id == user_id && a.source == AnchorSource::Directory && source > AnchorSource::Directory {
                a.pq = key.as_bytes().to_vec();
                a.source = source;
                a.at = now;
                a.flags |= flags;
                // An offer of exactly this key is settled; any other stays for the user.
                if a.conflict.as_ref().is_some_and(|c| c.offered == key.as_bytes()) {
                    a.conflict = None;
                }
                return AnchorOutcome::Replaced;
            }
            let offer = PqConflict { user_id: user_id.to_string(), offered_id: key.id(), at: now, offered: key.as_bytes().to_vec(), source, flags };
            match &mut a.conflict {
                // The same offer again: its strength and flags only grow.
                Some(c) if c.offered == offer.offered && c.user_id == offer.user_id => {
                    c.source = c.source.max(source);
                    c.flags |= flags;
                }
                // Keep the strongest offer seen.
                Some(c) if c.source > source => {}
                slot => *slot = Some(offer),
            }
            return AnchorOutcome::Conflict;
        }
        let upgraded = source > a.source || (flags & !a.flags) != 0;
        a.source = a.source.max(source);
        a.flags |= flags;
        if upgraded { AnchorOutcome::Upgraded } else { AnchorOutcome::Same }
    }

    /// Whether a NEW slot may be made for `ik` of `user_id`: a device of this account or of a
    /// contact that is listed (or being linked here), with the account under its limit (after
    /// pruning that account's prunable slots).
    fn pq_slot_admissible(&mut self, user_id: &str, ik: &[u8]) -> bool {
        if !self.pq_is_known_device(user_id, ik) {
            return false;
        }
        let ik = ik.to_vec();
        self.pq_make_room(user_id, &[&ik])
    }

    fn pq_slots_of(&self, user_id: &str) -> usize {
        self.pq.anchors.anchors.values().filter(|a| a.user_id == user_id).count()
    }

    /// Whether `ik` is a device of `user_id` this device knows now: for this account, itself, a
    /// sibling, a restored sibling awaiting confirmation, or a device it is linking; for a
    /// contact, a listed device (accepted or held).
    fn pq_is_known_device(&self, user_id: &str, ik: &[u8]) -> bool {
        // A device of this account being linked (here, before this device may know its own
        // account id).
        if self.pq.linking.iter().any(|(u, k)| u == user_id && k.as_slice() == ik) {
            return true;
        }
        if self.user_id.as_deref() == Some(user_id) {
            return self.store.identity_key().as_slice() == ik
                || self.siblings.values().any(|k| k.as_slice() == ik)
                || self.unconfirmed_siblings.values().any(|k| k.as_slice() == ik)
                || self.linked_here.contains(ik);
        }
        self.contacts.get(user_id).is_some_and(|c| c.live.iter().filter_map(|d| c.vouched.get(d)).chain(c.unvouched.values()).any(|k| k.as_slice() == ik))
    }

    /// Whether `ik` was removed from `user_id`'s account by a removal its owner signed.
    fn pq_owner_removed(&self, user_id: &str, ik: &[u8]) -> bool {
        self.acct.contact_tombstones.get(user_id).is_some_and(|set| set.iter().any(|k| k.as_slice() == ik))
    }

    /// Shrink `ik`'s slot to a tombstone: the key goes, the requirement stays (a device that had
    /// a PQ key, listed again, is never taken as classical). The account's count of entries does
    /// not change, and no tombstone is ever evicted.
    pub(super) fn pq_tomb(&mut self, ik: &[u8]) {
        let Some(a) = self.pq.anchors.anchors.get(ik) else { return };
        let proved = self.pq_proved(ik, a);
        // (a Session, Code or Verified slot, or one of a device its account vouched for)
        let Some(a) = self.pq.anchors.anchors.remove(ik) else { return };
        if proved {
            let flags = a.flags | a.conflict.as_ref().map_or(0, |c| c.flags);
            self.pq.anchors.tombs.insert(ik.to_vec(), PqTomb { user_id: a.user_id, flags, at: now_ms() as i64 });
        }
    }

    /// Whether a slot's device proved something a host cannot fake: vouched for by its account
    /// (a sibling of ours, a contact device with a valid chain, retired or not), or anchored from
    /// a session, a link code or a compared number.
    pub(super) fn pq_proved(&self, ik: &[u8], a: &PqAnchor) -> bool {
        // Flags (and a conflict's offer) can come from the host: never proof on their own.
        if a.source >= AnchorSource::Session {
            return true;
        }
        if self.user_id.as_deref() == Some(a.user_id.as_str()) {
            return self.siblings.values().any(|k| k.as_slice() == ik) || self.linked_here.contains(ik) || self.store.identity_key().as_slice() == ik;
        }
        self.contacts.get(&a.user_id).is_some_and(|c| c.vouched.values().any(|k| k.as_slice() == ik))
    }

    /// The user reset `user_id`'s security keys (only ever on the user's explicit, confirmed
    /// action): its tombstones and every slot go, except the Session, Code or Verified slots of
    /// devices its account still vouches for and lists, which keep their key (and any conflict).
    pub fn pq_reset_contact(&mut self, user_id: &str) {
        if self.pq.anchors_raw.is_some() {
            return;
        }
        let current: Vec<Vec<u8>> = self.contacts.get(user_id).map(|c| c.live.iter().filter_map(|d| c.vouched.get(d).cloned()).collect()).unwrap_or_default();
        self.pq.anchors.anchors.retain(|ik, a| a.user_id != user_id || (a.source >= AnchorSource::Session && current.contains(ik)));
        self.pq.anchors.tombs.retain(|_, t| t.user_id != user_id);
    }

    /// Whether `user_id` has no room for another device (the case `pq_reset_contact` repairs).
    pub fn pq_contact_full(&self, user_id: &str) -> bool {
        self.pq_room_plan(user_id, &[&Vec::new()], &[]).is_none()
    }

    /// `user_id`'s slots and tombstones.
    fn pq_entries_of(&self, user_id: &str) -> usize {
        self.pq_slots_of(user_id) + self.pq.anchors.tombs.values().filter(|t| t.user_id == user_id).count()
    }

    /// What making room for `new` in `user_id` would take, without changing anything: the slots
    /// to shrink or drop, or `None` when there is no room even then. Never touches `keep` (or
    /// `new`). First the account's unlisted first-use slots (proved: a tombstone, else dropped),
    /// and only if entries allow; then its host-only slots, oldest first.
    fn pq_room_plan(&self, user_id: &str, new: &[&Vec<u8>], keep: &[&Vec<u8>]) -> Option<Vec<Vec<u8>>> {
        // Nothing to add: nothing to make room for (even for an account already past the limit).
        if new.is_empty() {
            return Some(Vec::new());
        }
        let fresh = new.iter().filter(|ik| !self.pq.anchors.tombs.contains_key(**ik)).count();
        let (mut slots, mut entries) = (self.pq_slots_of(user_id) + new.len(), self.pq_entries_of(user_id) + fresh);
        let fits = |s: usize, e: usize| s <= MAX_SLOTS_PER_USER && e <= MAX_ENTRIES_PER_USER;
        if fits(slots, entries) {
            return Some(Vec::new());
        }
        let spare = |ik: &Vec<u8>| !new.contains(&ik) && !keep.contains(&ik);
        let mut plan = Vec::new();
        if entries <= MAX_ENTRIES_PER_USER {
            for (ik, a) in self.pq.anchors.anchors.iter().filter(|(ik, a)| a.user_id == user_id && a.source == AnchorSource::Directory && spare(ik) && !self.pq_is_known_device(user_id, ik)) {
                slots -= 1;
                if !self.pq_proved(ik, a) || self.pq_owner_removed(user_id, ik) {
                    entries -= 1;
                }
                plan.push(ik.clone());
            }
        }
        let mut host_only: Vec<(i64, &Vec<u8>)> = self.pq.anchors.anchors.iter().filter(|(ik, a)| a.user_id == user_id && spare(ik) && !plan.contains(ik) && !self.pq_proved(ik, a)).map(|(ik, a)| (a.at, ik)).collect();
        host_only.sort();
        for (_, ik) in host_only {
            if fits(slots, entries) {
                break;
            }
            slots -= 1;
            entries -= 1;
            plan.push(ik.clone());
        }
        fits(slots, entries).then_some(plan)
    }

    /// Carry out a plan from `pq_room_plan` (only once every other check has passed).
    fn pq_apply_room_plan(&mut self, user_id: &str, plan: Vec<Vec<u8>>) {
        for ik in plan {
            if self.pq_owner_removed(user_id, &ik) {
                self.pq.anchors.anchors.remove(&ik);
            } else {
                // Proved: a tombstone; host-only: dropped.
                self.pq_tomb(&ik);
            }
        }
    }

    /// Room for `new`: planned, then carried out only if it makes the room (a refusal changes
    /// nothing).
    fn pq_make_room(&mut self, user_id: &str, new: &[&Vec<u8>]) -> bool {
        match self.pq_room_plan(user_id, new, &[]) {
            Some(plan) => {
                self.pq_apply_room_plan(user_id, plan);
                true
            }
            None => false,
        }
    }

    /// `user_id`'s Directory slots of devices it no longer lists become tombstones (never a
    /// plain delete: "not listed" is the host's word). A slot or tombstone of a device its
    /// owner removed with a signed removal is deleted.
    fn pq_prune_user(&mut self, user_id: &str) {
        let gone: Vec<(Vec<u8>, bool)> = self
            .pq
            .anchors
            .anchors
            .iter()
            .filter(|(ik, a)| a.user_id == user_id && a.source == AnchorSource::Directory && !self.pq_is_known_device(user_id, ik))
            .map(|(ik, _)| (ik.clone(), self.pq_owner_removed(user_id, ik)))
            .collect();
        for (ik, removed) in gone {
            if removed {
                self.pq.anchors.anchors.remove(&ik);
            } else {
                self.pq_tomb(&ik);
            }
        }
        let removed: Vec<Vec<u8>> = self.pq.anchors.tombs.iter().filter(|(ik, t)| t.user_id == user_id && self.pq_owner_removed(user_id, ik)).map(|(ik, _)| ik.clone()).collect();
        for ik in removed {
            self.pq.anchors.tombs.remove(&ik);
        }
    }

    /// After the user compared the v3 number for exactly `compared` (every check and the marking
    /// done): slots outside that set of devices their owner removed (signed) go. A slot is never
    /// shrunk because the host stopped listing its device: a Session, Code or Verified slot
    /// keeps its key, so the device, listed again, still needs both halves.
    pub(super) fn pq_settle_compared(&mut self, user_id: &str, compared: &[pq::DeviceKeys]) {
        let removed: Vec<Vec<u8>> = self.pq.anchors.anchors.iter().filter(|(ik, a)| a.user_id == user_id && !compared.iter().any(|d| d.ec_identity_key == **ik) && self.pq_owner_removed(user_id, ik)).map(|(ik, _)| ik.clone()).collect();
        for ik in removed {
            self.pq.anchors.anchors.remove(&ik);
        }
    }

    /// Maintenance: prune every account's prunable slots.
    pub(super) fn pq_prune(&mut self) {
        if self.pq.anchors_raw.is_some() {
            return;
        }
        let users: BTreeSet<String> = self.pq.anchors.anchors.values().map(|a| a.user_id.clone()).chain(self.pq.anchors.tombs.values().map(|t| t.user_id.clone())).collect();
        for u in users {
            self.pq_prune_user(&u);
        }
    }

    /// The conflicting offer held for `ik`, if any.
    pub(super) fn pq_conflict(&self, ik: &[u8]) -> Option<&PqConflict> {
        self.pq.anchors.anchors.get(ik).and_then(|a| a.conflict.as_ref())
    }

    /// How much the announcement being handled from `sender` is worth, by the session it ARRIVED
    /// on (not the current one, which may be another): `Session` only for one that existed when
    /// this device got its PQ identity or that this device started on a PQ-verified bundle;
    /// `Directory` for anything newer, or if the session is not known.
    pub(super) fn pq_session_grade(&self, sender: &DeviceAddress) -> AnchorSource {
        let (Ok(name), Some(base)) = (sender.name(), self.spq.arrived_on.as_ref()) else { return AnchorSource::Directory };
        let known = |m: &BTreeMap<String, Vec<u8>>| m.get(&name) == Some(base);
        if known(&self.pq.id.pre_pq_sessions) || known(&self.pq.id.initiated) {
            AnchorSource::Session
        } else {
            AnchorSource::Directory
        }
    }

    /// A combined EC + PQ check for a record signed by the device with `signer_ik`.
    ///
    /// The PQ half is REQUIRED when the signer's key is anchored at `Session` strength or better
    /// (or is this device's own key), and whenever one is present. A `Directory` (first-use)
    /// anchor does not make EC-only records invalid: records a device signed before it had a PQ
    /// key carry no PQ half, and a first-use anchor is no stronger evidence than the host's word
    /// that the device is no longer classical.
    pub(super) fn pq_verdict(&self, ec_valid: bool, signer_ik: &[u8], message: &[u8], pq_signature: Option<&[u8]>) -> Verdict {
        // Unreadable PQ state: a signer that may have been anchored (or this device, once its
        // own PQ identity is unreadable) cannot be checked, so nothing from it counts.
        if self.pq_unverifiable(signer_ik) {
            return Verdict::Invalid;
        }
        let own = (signer_ik == self.store.identity_key().as_slice()).then(|| self.pq.id.seed.map(|s| PqSecret::from_seed(s).public())).flatten();
        let (key, strong) = match own {
            Some(k) => (Some(k), true),
            None => match self.pq.anchors.anchors.get(signer_ik) {
                Some(a) => match PqPublic::decode(&a.pq) {
                    Some(k) => (Some(k), a.source >= AnchorSource::Session),
                    // An anchor that no longer decodes: nothing EC-only from this signer.
                    None => return if pq_signature.is_none() && ec_valid && self.pq.is_legacy(signer_ik, &pq::record_hash(signer_ik, message)) { Verdict::Classical } else { Verdict::Invalid },
                },
                None => (None, false),
            },
        };
        // Strongly anchored (or ourselves): an EC-only record counts only if this device took
        // it before the signer was strongly anchored (a remembered record hash), never because
        // of anything the record or its signer claims.
        if strong && pq_signature.is_none() && ec_valid && !PQ_REQUIRED && self.pq.is_legacy(signer_ik, &pq::record_hash(signer_ik, message)) {
            return Verdict::Classical;
        }
        let enforce = strong || pq_signature.is_some() || PQ_REQUIRED;
        pq::verify_hybrid(ec_valid, key.as_ref().filter(|_| enforce), message, signer_ik, pq_signature)
    }

    /// [`Self::pq_verdict`] under the current policy. A record accepted on its EC signature
    /// alone is remembered (by hash), so it stays valid after its signer is strongly anchored.
    pub(super) fn pq_accepts(&self, ec_valid: bool, signer_ik: &[u8], message: &[u8], pq_signature: Option<&[u8]>) -> bool {
        let verdict = self.pq_verdict(ec_valid, signer_ik, message, pq_signature);
        let ok = verdict.accepted(!PQ_REQUIRED);
        if ok && verdict == Verdict::Classical {
            let own = signer_ik == self.store.identity_key().as_slice();
            self.pq.note_legacy(signer_ik, pq::record_hash(signer_ik, message), own);
        }
        ok
    }

    /// Whether this device holds a PQ anchor or conflict for any device `user_id` ever had (or,
    /// while stored anchors are unreadable, cannot tell). User-wide: a device that is gone
    /// still counts.
    pub(super) fn pq_contact_has_keys(&self, user_id: &str) -> bool {
        self.pq.anchors_raw.is_some()
            || self.pq.anchors.anchors.values().any(|a| a.user_id == user_id || a.conflict.as_ref().is_some_and(|c| c.user_id == user_id))
            || self.pq.anchors.tombs.values().any(|t| t.user_id == user_id)
    }

    /// Whether stored PQ state is unreadable.
    pub(super) fn pq_unreadable(&self) -> bool {
        self.pq.identity_raw.is_some() || self.pq.anchors_raw.is_some()
    }

    /// Refuse an action that adds a device or changes a key while stored PQ state is unreadable.
    pub(super) fn pq_require_readable(&self) -> Result<(), EngineError> {
        if self.pq_unreadable() {
            return Err(EngineError::Protocol(PQ_UNREADABLE));
        }
        Ok(())
    }

    /// While PQ state is unreadable: whether `ik` may have been anchored (it appears in the
    /// unreadable anchors, or is a device we hold a session with or know as a sibling or a
    /// contact's), or is this device's own key while its PQ identity is unreadable.
    pub(super) fn pq_unverifiable(&self, ik: &[u8]) -> bool {
        if self.pq.identity_raw.is_some() && ik == self.store.identity_key().as_slice() {
            return true;
        }
        let Some(raw) = &self.pq.anchors_raw else { return false };
        if ik.is_empty() {
            return true;
        }
        raw.windows(ik.len()).any(|w| w == ik)
            || self.siblings.values().any(|k| k.as_slice() == ik)
            || self.contacts.values().any(|c| c.vouched.values().chain(c.unvouched.values()).any(|k| k.as_slice() == ik))
            || self.store.session_base_keys().into_iter().any(|(peer, _)| self.pinned_identity(&peer).is_some_and(|k| k.as_slice() == ik))
    }

    /// Set aside unreadable stored PQ state (the user's explicit repair): its anchors are
    /// dropped and, if the identity was unreadable, a new PQ identity is made at the next
    /// maintenance. Peers then see this device's key change and compare safety numbers again.
    pub fn pq_reset_unreadable(&mut self) {
        self.mailbox_reset_unreadable();
        self.spq_reset_unreadable();
        self.cc_reset_unreadable();
        if self.pq.anchors_raw.take().is_some() {
            self.pq.anchors = PqAnchors::default();
        }
        if self.pq.identity_raw.take().is_some() {
            self.pq.id = PqIdentityState::default();
        }
        self.host_pq_reset_unreadable();
    }

    /// [`Self::pq_accepts`] for a link signature from a device listing. An older host (one that
    /// never took this device's PQ key) does not relay link co-signatures, so while additive,
    /// an EC-only link counts there. Once the host has taken the key it stays a PQ host.
    /// Never for a linker anchored at `Session` or stronger (or this device itself): those
    /// always get the full hybrid check.
    pub(super) fn pq_link_accepts(&self, ec_valid: bool, linker_ik: &[u8], message: &[u8], pq_signature: Option<&[u8]>) -> bool {
        let strong = linker_ik == self.store.identity_key().as_slice() || self.pq.anchors.anchors.get(linker_ik).is_some_and(|a| a.source >= AnchorSource::Session);
        if !strong && pq_signature.is_none() && ec_valid && !PQ_REQUIRED && self.pq.host_without_pq && !self.pq.id.server_has_key && !self.pq_unreadable() {
            return true;
        }
        self.pq_accepts(ec_valid, linker_ik, message, pq_signature)
    }

    /// A device's PQ trust for the apps.
    pub(super) fn pq_trust_of(&self, ec_identity_key: &[u8]) -> (PqTrust, Option<AnchorSource>, Option<String>) {
        if self.pq_conflict(ec_identity_key).is_some() {
            return (PqTrust::Mismatch, None, None);
        }
        match self.pq.anchors.anchors.get(ec_identity_key) {
            None => (PqTrust::Classical, None, None),
            Some(a) => {
                let fp = PqPublic::decode(&a.pq).map(|k| pq::pq_fingerprint(&k));
                (if a.source == AnchorSource::Verified { PqTrust::Verified } else { PqTrust::NotVerified }, Some(a.source), fp)
            }
        }
    }

    /// The PQ state of each live device of `user_id` (our own account: our siblings).
    pub fn pq_devices(&self, user_id: &str) -> Vec<DevicePq> {
        let devices: Vec<(String, Vec<u8>)> = if self.user_id.as_deref() == Some(user_id) {
            self.siblings.iter().map(|(d, k)| (d.clone(), k.clone())).collect()
        } else {
            match self.contacts.get(user_id) {
                Some(c) => c.live.iter().filter_map(|d| Some((d.clone(), c.vouched.get(d).or_else(|| c.unvouched.get(d))?.clone()))).collect(),
                None => Vec::new(),
            }
        };
        devices
            .into_iter()
            .map(|(device_id, ik)| {
                let (state, source, fingerprint) = self.pq_trust_of(&ik);
                DevicePq { device_id, state, source, fingerprint }
            })
            .collect()
    }

    /// The weakest PQ state over a contact's live devices (what a conversation shows).
    pub fn contact_pq_trust(&self, user_id: &str) -> PqTrust {
        let devices = self.pq_devices(user_id);
        if devices.is_empty() {
            return PqTrust::Classical;
        }
        let rank = |t: PqTrust| match t {
            PqTrust::Mismatch => 0,
            PqTrust::Classical => 1,
            PqTrust::NotVerified => 2,
            PqTrust::Verified => 3,
        };
        devices.iter().map(|d| d.state).min_by_key(|t| rank(*t)).unwrap_or(PqTrust::Classical)
    }

    /// Does any live device of `user_id` still run a build without PQ identity?
    pub fn pq_update_required(&self, user_id: &str) -> bool {
        self.pq_devices(user_id).iter().any(|d| d.state == PqTrust::Classical)
    }

    /// The user accepted the PQ key now offered for a device whose anchored key differs (it
    /// was reinstalled). Only from the app, after the user decided. The offered key (bound, as
    /// every recorded conflict is) becomes the anchor at the strength it arrived with, capped
    /// at `Session`. A `Verified` anchor is never replaced this way unless the new key came
    /// with `Session` or `Code` strength: otherwise the conflict stays until the v3 safety
    /// number is compared again (`verify_contact_v3`). Returns how many conflicts remain.
    pub fn pq_forget_conflicts(&mut self, user_id: &str) -> usize {
        let in_conflict = |a: &PqAnchor| a.conflict.as_ref().is_some_and(|c| c.user_id == user_id);
        if self.pq.anchors_raw.is_some() {
            return self.pq.anchors.anchors.values().filter(|a| in_conflict(a)).count();
        }
        let mut left = 0;
        for a in self.pq.anchors.anchors.values_mut().filter(|a| in_conflict(a)) {
            let Some(c) = a.conflict.clone() else { continue };
            if a.source == AnchorSource::Verified && c.source < AnchorSource::Session {
                left += 1;
                continue;
            }
            // The slot takes the offered key (same device, same slot: never refused).
            *a = PqAnchor { user_id: c.user_id, pq: c.offered, source: c.source.min(AnchorSource::Session), at: now_ms() as i64, flags: a.flags | c.flags, conflict: None };
        }
        left
    }

    /// The user compared the v3 safety number covering exactly these devices: every one of them
    /// with an anchored PQ key becomes `Verified`.
    pub(super) fn pq_mark_verified(&mut self, user_id: &str, devices: &[pq::DeviceKeys]) -> Result<(), EngineError> {
        if self.pq.anchors_raw.is_some() {
            return Err(EngineError::Protocol(PQ_UNREADABLE));
        }
        // Planned as a dry run, and carried out only now that every other check has passed.
        let Some(plan) = self.pq_record_plan(user_id, devices) else {
            return Err(EngineError::Protocol(PQ_TABLE_FULL));
        };
        self.pq_apply_room_plan(user_id, plan);
        let mut refused = false;
        let own_ik = self.store.identity_key();
        for d in devices {
            if let Some(k) = d.pq.as_ref().filter(|_| d.ec_identity_key != own_ik) {
                // The number covered the OFFERED key of a device in conflict: comparing it is
                // what replaces the old anchor.
                if let Some(a) = self.pq.anchors.anchors.get_mut(&d.ec_identity_key).filter(|a| a.conflict.as_ref().is_some_and(|c| c.offered == k.as_bytes())) {
                    let flags = a.flags | a.conflict.as_ref().map_or(0, |c| c.flags);
                    *a = PqAnchor { user_id: user_id.to_string(), pq: k.as_bytes().to_vec(), source: AnchorSource::Verified, at: now_ms() as i64, flags, conflict: None };
                    continue;
                }
                refused |= self.pq_anchor_key(user_id, &d.ec_identity_key, k, AnchorSource::Verified, 0) == AnchorOutcome::Refused;
            }
        }
        if refused {
            return Err(EngineError::Protocol(PQ_TABLE_FULL));
        }
        Ok(())
    }

    /// Whether every device in `devices` can be recorded (it has a slot, or its account has room
    /// and it is a device this device knows), checked before anything is marked.
    /// A dry run: changes nothing. Every compared device is kept out of any room-making.
    pub(super) fn pq_can_record(&self, user_id: &str, devices: &[pq::DeviceKeys]) -> bool {
        self.pq_record_plan(user_id, devices).is_some()
    }

    /// What recording `devices` would take (see `pq_room_plan`), or `None` if it cannot be done.
    fn pq_record_plan(&self, user_id: &str, devices: &[pq::DeviceKeys]) -> Option<Vec<Vec<u8>>> {
        if self.pq.anchors_raw.is_some() {
            return None;
        }
        let own_ik = self.store.identity_key();
        let keep: Vec<&Vec<u8>> = devices.iter().map(|d| &d.ec_identity_key).collect();
        let new: Vec<&Vec<u8>> = devices.iter().filter(|d| d.pq.is_some() && d.ec_identity_key != own_ik && !self.pq.anchors.anchors.contains_key(&d.ec_identity_key)).map(|d| &d.ec_identity_key).collect();
        if new.iter().any(|ik| !self.pq_is_known_device(user_id, ik)) {
            return None;
        }
        self.pq_room_plan(user_id, &new, &keep)
    }

    // ---- safety numbers v3 (cover the PQ keys) ----

    /// The two v3 halves `(ours, theirs)` when every device on both sides has a PQ key here;
    /// `None` while any is classical (the v2 number is then the one to compare).
    pub(super) async fn account_fingerprints_v3(&mut self, user_id: &str) -> Result<Option<(String, String)>, EngineError> {
        let (ours, theirs) = self.safety_sets(user_id).await?;
        let local = self.local()?;
        // A device whose key this device has not seen yet: asked of the host (first use, bound
        // to its identity key), best effort.
        let missing: Vec<DeviceAddress> = {
            let own = self.store.identity_key();
            let mut out = Vec::new();
            for (uid, set) in [(local.user_id.as_str(), &ours), (user_id, &theirs)] {
                for ik in set.iter().filter(|ik| **ik != own && self.pq_anchor(ik).is_none() && self.pq_conflict(ik).is_none()) {
                    let device = if uid == local.user_id {
                        self.siblings.iter().find(|(_, k)| *k == ik).map(|(d, _)| d.clone())
                    } else {
                        self.contacts.get(uid).and_then(|c| c.vouched.iter().chain(c.unvouched.iter()).find(|(_, k)| *k == ik).map(|(d, _)| d.clone()))
                    };
                    if let Some(d) = device {
                        out.push(DeviceAddress::new(uid, &d));
                    }
                }
            }
            out
        };
        for peer in missing.into_iter().take(16) {
            let _ = self.pq_fetch_identity(&peer).await;
        }
        let (a, b) = (self.pq_device_keys(&ours), self.pq_device_keys(&theirs));
        if !pq::all_post_quantum(&a, &b) {
            return Ok(None);
        }
        Ok(pq::account_fingerprints_v3(&local.user_id, &a, user_id, &b))
    }

    /// The 60-digit v3 safety number with `user_id`, when both accounts are fully post-quantum.
    pub async fn safety_number_v3(&mut self, user_id: &str) -> Result<Option<String>, EngineError> {
        Ok(self.account_fingerprints_v3(user_id).await?.map(|(x, y)| if x <= y { format!("{x}{y}") } else { format!("{y}{x}") }))
    }

    /// The v3 QR payload this device shows for `user_id` (directional), when available.
    pub async fn safety_qr_v3(&mut self, user_id: &str) -> Result<Option<String>, EngineError> {
        Ok(self.account_fingerprints_v3(user_id).await?.map(|(x, y)| pq::safety_qr_payload_v3(&x, &y)))
    }

    /// Check a v3 code scanned live from `user_id`'s screen: `Ok(Some(number))` on a match,
    /// `Ok(None)` when it is not a v3 code (or v3 is not available here), `Err(IdentityChanged)`
    /// on a v3 code that does not match.
    pub async fn check_safety_qr_v3(&mut self, user_id: &str, scanned: &str) -> Result<Option<String>, EngineError> {
        let Some((x, y)) = self.account_fingerprints_v3(user_id).await? else { return Ok(None) };
        match pq::safety_qr_matches_v3(scanned, &x, &y) {
            None => Ok(None),
            Some(false) => Err(EngineError::IdentityChanged(user_id.to_string())),
            Some(true) => Ok(Some(if x <= y { format!("{x}{y}") } else { format!("{y}{x}") })),
        }
    }

    /// The user compared the v3 number `displayed` with `user_id`: on a match, every device on
    /// both sides gets its PQ key anchored as `Verified`, and the contact is verified as with
    /// the v2 number (v3 covers the same EC keys).
    pub async fn verify_contact_v3(&mut self, user_id: &str, displayed: &str) -> Result<(), EngineError> {
        self.fetch_devices(user_id).await?;
        let current = self.safety_number_v3(user_id).await?.ok_or(EngineError::Protocol("not every device has a post-quantum key yet"))?;
        if !skwod_crypto::link::same_safety_number(displayed, &current) {
            return Err(EngineError::IdentityChanged(user_id.to_string()));
        }
        let (ours, theirs) = self.safety_sets(user_id).await?;
        let local = self.local()?;
        let (a, b) = (self.pq_device_keys(&ours), self.pq_device_keys(&theirs));
        // Every PQ key the number covers must be recordable before anything is verified, so a
        // refusal never leaves the contact verified on the classical half alone.
        if !self.pq_can_record(&local.user_id, &a) || !self.pq_can_record(user_id, &b) {
            return Err(EngineError::Protocol(PQ_TABLE_FULL));
        }
        // The v3 number covers the same EC keys as v2: verify the contact first, and only then
        // the PQ keys (nothing is marked if that fails).
        let (x, y) = self.account_fingerprints(user_id).await?;
        let v2 = if x <= y { format!("{x}{y}") } else { format!("{y}{x}") };
        self.verify_contact_classical(user_id, &v2).await?;
        self.pq_mark_verified(&local.user_id, &a)?;
        self.pq_mark_verified(user_id, &b)?;
        self.pq_settle_compared(user_id, &b);
        Ok(())
    }

    // ---- what peers send ----

    /// `Content::PqIdentity` from `sender` (already authenticated as the pinned device).
    pub(super) async fn on_pq_identity(&mut self, sender: &DeviceAddress, pq_public: Vec<u8>, bind: Vec<u8>, flags: u8) {
        let Some(pin) = self.pinned_identity(sender) else { return };
        if !self.store.has_session_with(sender, &pin) {
            return;
        }
        let Some(key) = PqPublic::decode(&pq_public) else { return };
        if !key.verify_bind(&sender.user_id, &pin, &bind) {
            return;
        }
        let grade = self.pq_session_grade(sender);
        // Not acknowledged unless it is now the key held for that device.
        if matches!(self.pq_anchor_key(&sender.user_id, &pin, &key, grade, flags), AnchorOutcome::Conflict | AnchorOutcome::Refused) {
            return;
        }
        // Tell it we have it (it stops re-sending); a build without PQ never answers.
        let ack = Content::PqAck { pq_id: key.id(), flags };
        let _ = self.send_content(std::slice::from_ref(sender), &ack).await;
    }

    /// `Content::PqAck`: the peer holds our current key (with those flags).
    pub(super) fn on_pq_ack(&mut self, sender: &DeviceAddress, pq_id: [u8; 32], flags: u8) {
        let Some(seed) = self.pq.id.seed else { return };
        let Ok(name) = sender.name() else { return };
        if PqSecret::from_seed(seed).public().id() == pq_id && self.pq.id.acked.len() < MAX_SESSIONS {
            self.pq.id.acked.insert(name, flags);
        }
    }

    /// Note what the directory lists for a device (`pq_id` in a listing row).
    pub(super) fn pq_note_listed(&mut self, user_id: &str, ec_identity_key: &[u8], pq_id_hex: Option<&str>) {
        // A bare id is the host's word with no binding: it is kept only as a hint (a bundle
        // offering another key is refused for this fetch) and never touches an anchor.
        let _ = user_id;
        let Some(id) = pq_id_hex.and_then(hex32) else { return };
        self.pq.listed.insert(ec_identity_key.to_vec(), id);
    }

    // ---- prekey bundles ----

    /// Check a prekey bundle's PQ parts before the session is set up (`ensure_session`). A device
    /// with an anchored key that said its prekeys are co-signed (or whose bundle carries its PQ
    /// key) must present valid co-signatures on BOTH the signed prekey and the Kyber prekey
    /// served; a bundle that carries a PQ key is TOFU-anchored when nothing is anchored yet.
    /// Returns whether the bundle was PQ-verified.
    #[cfg(test)]
    pub(super) fn pq_check_bundle(&mut self, peer: &DeviceAddress, pin: &[u8], v: &serde_json::Value) -> Result<bool, EngineError> {
        self.pq_check_bundle_full(peer, pin, v).map(|(strong, _)| strong)
    }

    /// [`Self::pq_check_bundle`], also saying whether the bundle's co-signatures verified under
    /// the key anchored for the device (of any strength): `(strong, cosigned)`. A session set up
    /// on a co-signed bundle needs no session proof from the responder (`session_pq`).
    pub(super) fn pq_check_bundle_full(&mut self, peer: &DeviceAddress, pin: &[u8], v: &serde_json::Value) -> Result<(bool, bool), EngineError> {
        if self.pq_unverifiable(pin) {
            return Err(EngineError::Protocol(PQ_UNREADABLE));
        }
        let b = |val: &serde_json::Value| val.as_str().and_then(|s| B64.decode(s).ok());
        let offered = match (b(&v["pq_public"]), b(&v["pq_bind"])) {
            (Some(pk), Some(bind)) => {
                let key = PqPublic::decode(&pk).ok_or(EngineError::Protocol("bundle PQ key"))?;
                if !key.verify_bind(&peer.user_id, pin, &bind) {
                    return Err(EngineError::Protocol("bundle PQ key binding"));
                }
                if self.pq.listed.get(pin).is_some_and(|id| *id != key.id()) {
                    return Err(EngineError::IdentityChanged(peer.user_id.clone()));
                }
                Some(key)
            }
            _ => None,
        };
        if self.pq_conflict(pin).is_some() {
            return Err(EngineError::IdentityChanged(peer.user_id.clone()));
        }
        let Some(anchor) = self.pq.anchors.anchors.get(pin).cloned() else {
            // Nothing anchored: a bundle carrying a bound PQ key must also carry valid
            // co-signatures under it; only then is the key taken on first use. A key first seen
            // in this response is never what makes the session count as PQ-verified.
            // A device whose slot said its prekeys are co-signed (kept in its tombstone) is
            // never taken as classical when it is listed again.
            if offered.is_none() && self.pq.anchors.tombs.get(pin).is_some_and(|t| t.flags & PQF_PREKEYS != 0) {
                return Err(EngineError::Protocol("prekey bundle is not post-quantum signed"));
            }
            if let Some(key) = &offered {
                if !Self::pq_bundle_cosigned(key, pin, v) {
                    return Err(EngineError::Protocol("prekey bundle is not post-quantum signed"));
                }
                // A device that cannot be anchored (its account is past the device limit) is
                // not messaged: fail closed.
                // (While stored anchors are unreadable nothing is anchored, and a device never
                // seen before is handled as classical; suspects were refused above.)
                if self.pq_anchor_key(&peer.user_id, pin, key, AnchorSource::Directory, PQF_PREKEYS) == AnchorOutcome::Refused && self.pq.anchors_raw.is_none() {
                    return Err(EngineError::Protocol(PQ_TABLE_FULL));
                }
                return Ok((false, self.pq.anchors_raw.is_none()));
            } else if PQ_REQUIRED {
                return Err(EngineError::Protocol("prekey bundle is not post-quantum signed"));
            }
            return Ok((false, false));
        };
        let key = PqPublic::decode(&anchor.pq).ok_or(EngineError::Protocol("anchored PQ key"))?;
        if let Some(off) = offered.as_ref().filter(|o| o.as_bytes() != anchor.pq.as_slice()) {
            // Another bound key: a conflict (or, over a first-use anchor, still only first-use
            // strength, which does not replace it). Co-signatures that verify under the offered
            // key carry PQF_PREKEYS with the offer.
            let flags = if Self::pq_bundle_cosigned(off, pin, v) { PQF_PREKEYS } else { 0 };
            // Conflict (kept in the slot) or Refused: either way the session fails closed.
            let _ = self.pq_anchor_key(&peer.user_id, pin, off, AnchorSource::Directory, flags);
            return Err(EngineError::IdentityChanged(peer.user_id.clone()));
        }
        // Anchored: the bundle must be co-signed under that key, whatever the anchor's flags. A
        // session set up on an EC-only bundle would carry content before the peer proved it
        // (an older host that drops co-signatures: the send fails, and says so).
        if !Self::pq_bundle_cosigned(&key, pin, v) {
            return Err(EngineError::Protocol("prekey bundle is not post-quantum signed"));
        }
        // The slot exists, so this only adds the flag (never Refused).
        if anchor.flags & PQF_PREKEYS == 0 && self.pq_anchor_key(&peer.user_id, pin, &key, AnchorSource::Directory, PQF_PREKEYS) == AnchorOutcome::Refused {
            return Err(EngineError::Protocol(PQ_TABLE_FULL));
        }
        // PQ-verified for the session (`pq_note_initiated`) only under an anchor that existed
        // before this response and came from somewhere other than the host.
        Ok((anchor.source >= AnchorSource::Session, true))
    }

    fn pq_bundle_cosigned(key: &PqPublic, pin: &[u8], v: &serde_json::Value) -> bool {
        let b = |val: &serde_json::Value| val.as_str().and_then(|s| B64.decode(s).ok());
        let (Some(spk), Some(spk_sig)) = (b(&v["signed_prekey"]["public"]), b(&v["signed_prekey"]["pq_signature"])) else { return false };
        if !key.verify_cosign(&spk, pin, &spk_sig) {
            return false;
        }
        let Some(kyber) = b(&v["kyber_prekey"]["public"]) else { return false };
        if let Some(sig) = b(&v["kyber_prekey"]["pq_signature"]) {
            // The last-resort key, co-signed on its own.
            return key.verify_cosign(&kyber, pin, &sig);
        }
        // A one-time key: in a co-signed batch.
        let batch = &v["kyber_batch"];
        let (Some(root), Some(count), Some(sig), Some(index), Some(id)) = (
            b(&batch["root"]).and_then(|r| <[u8; 32]>::try_from(r).ok()),
            batch["count"].as_u64().and_then(|n| u32::try_from(n).ok()),
            b(&batch["pq_signature"]),
            v["kyber_prekey"]["pq_index"].as_u64().and_then(|n| u32::try_from(n).ok()),
            v["kyber_prekey"]["id"].as_u64().and_then(|n| u32::try_from(n).ok()),
        ) else {
            return false;
        };
        let path: Option<Vec<[u8; 32]>> = v["kyber_prekey"]["pq_path"].as_array().map(|a| a.iter().filter_map(|h| b(h).and_then(|x| <[u8; 32]>::try_from(x).ok())).collect());
        let Some(path) = path.filter(|p| p.len() == v["kyber_prekey"]["pq_path"].as_array().map_or(0, Vec::len)) else { return false };
        key.verify_cosign(&pq::kyber_batch_message(&root, count), pin, &sig) && pq::verify_kyber_batch_path(&root, count, index, &pq::kyber_leaf(id, &kyber), &path)
    }

    /// After a session was set up on a PQ-verified bundle: it is responder-authenticated, so
    /// what the peer announces on it counts as `Session`.
    pub(super) fn pq_note_initiated(&mut self, peer: &DeviceAddress) {
        if let (Ok(name), Some(base)) = (peer.name(), self.store.session_base_key(peer)) {
            if self.pq.id.initiated.len() < MAX_SESSIONS || self.pq.id.initiated.contains_key(&name) {
                self.pq.id.initiated.insert(name, base);
            }
        }
    }

    // ---- signed records (owner statements, bot approvals) ----

    /// An owner statement as served in `row`: both halves once the signer's PQ key is anchored.
    pub(super) fn pq_statement_ok(&self, st: &skwod_crypto::link::OwnerStatement, identity: &[u8], sig: &[u8], row: &serde_json::Value) -> bool {
        self.pq_accepts(st.verify(identity, sig), identity, &st.message(), pq_row_sig(row).as_deref())
    }

    /// A bot approval as served in `row`.
    pub(super) fn pq_bot_approval_ok(&self, a: &skwod_crypto::bot::BotApproval, identity: &[u8], sig: &[u8], row: &serde_json::Value) -> bool {
        self.pq_accepts(a.verify(identity, sig), identity, &a.message(), pq_row_sig(row).as_deref())
    }

    // ---- linking ----

    /// On the approving device: co-sign the link, and when the request bound the new device's PQ
    /// key to the code (`proof_v2`), anchor that key as `Code` and answer with our own PQ key
    /// bound the same way (`approval_mac_v2`). `request` is the server's request row (Null when
    /// it carries nothing).
    /// A request that carries any PQ field must prove its key under the code, or the approval
    /// is refused (it is never quietly approved as classical).
    pub(super) fn pq_link_offer(code: &str, user_id: &str, new_identity: &[u8], request: &serde_json::Value) -> Result<Option<PqPublic>, EngineError> {
        let b = |val: &serde_json::Value| val.as_str().and_then(|s| B64.decode(s).ok());
        if request["pq_public"].is_null() && request["proof_v2"].is_null() {
            return Ok(None);
        }
        let (Some(pk), Some(proof)) = (b(&request["pq_public"]), b(&request["proof_v2"])) else {
            return Err(EngineError::Protocol("the new device's post-quantum key is incomplete"));
        };
        let key = PqPublic::decode(&pk).ok_or(EngineError::Protocol("the new device's post-quantum key"))?;
        if !pq::verify_request_proof_v2(code, user_id, new_identity, &key.id(), &proof) {
            return Err(EngineError::Protocol("the new device's post-quantum key is not bound to this code"));
        }
        Ok(Some(key))
    }

    /// Add our PQ parts to a link approval for `new_identity`, whose own PQ key (if it offered
    /// one) was checked by [`Self::pq_link_offer`].
    pub(super) fn pq_link_approval(&mut self, code: &str, user_id: &str, new_identity: &[u8], key: Option<PqPublic>, body: &mut serde_json::Value) -> Result<(), EngineError> {
        let Some(sig) = self.pq_cosign_b64(&skwod_crypto::link::link_message(user_id, new_identity)) else { return Ok(()) };
        body["pq_signature"] = serde_json::Value::String(sig);
        let Some(own) = self.pq_public() else { return Ok(()) };
        body["pq_public"] = serde_json::Value::String(B64.encode(own.as_bytes()));
        if let Some(key) = key {
            self.pq_note_linking(user_id, new_identity);
            if self.pq_anchor_key(user_id, new_identity, &key, AnchorSource::Code, 0) == AnchorOutcome::Refused {
                return Err(EngineError::Protocol(PQ_TABLE_FULL));
            }
            let mac = pq::approval_mac_v2(code, user_id, &self.store.identity_key(), new_identity, &own.id(), &key.id());
            body["approval_mac_v2"] = serde_json::Value::String(B64.encode(mac));
        }
        Ok(())
    }

    /// Remember that `ik` is a device of `user_id` being linked (this run only, the last 8).
    pub(super) fn pq_note_linking(&mut self, user_id: &str, ik: &[u8]) {
        if self.pq.linking.len() >= 8 {
            self.pq.linking.remove(0);
        }
        self.pq.linking.push((user_id.to_string(), ik.to_vec()));
    }

    // ---- enrollment ----

    /// Create the PQ identity if needed, publish it to the host, and announce it to every
    /// trusted peer we hold a session with that has not acknowledged it. Called from key
    /// maintenance; failures are retried at the next pass.
    pub async fn pq_enroll(&mut self) -> Result<(), EngineError> {
        let secret = self.pq_secret().ok_or(EngineError::Protocol("the stored post-quantum identity could not be read"))?;
        let user_id = self.user_id.clone().ok_or(EngineError::NotRegistered)?;
        let device_id = self.local()?.device_id;
        let public = secret.public();
        if !self.pq.id.server_has_key {
            let bind = self.store.sign_pq_bind(&secret, &user_id)?;
            let payload = skwod_crypto::link::op_payload(&[public.as_bytes(), &bind]);
            let proof = self.device_proof("pq-enroll", &device_id, &payload)?;
            let body = serde_json::json!({ "device_id": device_id, "pq_public": B64.encode(public.as_bytes()), "pq_bind": B64.encode(&bind) });
            match self.api.signed(reqwest::Method::POST, "/api/e2ee/devices/pq-identity", Some(body), &proof).await {
                Ok(_) => {
                    self.pq.id.server_has_key = true;
                    self.pq.host_without_pq = false;
                }
                // An older host (no such route): stay classical towards the host; peers still get
                // the key over sessions. A host holding another key for this device (409) is an
                // error, never taken for an older host.
                Err(crate::client::ClientError::Status { status: 404 | 405, .. }) => self.pq.host_without_pq = true,
                Err(e) => return Err(e.into()),
            }
        }
        self.pq_announce().await;
        Ok(())
    }

    /// Send our PQ identity to peers that have not acknowledged the current one.
    pub(super) async fn pq_announce(&mut self) {
        let Some(seed) = self.pq.id.seed else { return };
        let Some(user_id) = self.user_id.clone() else { return };
        let secret = PqSecret::from_seed(seed);
        let Ok(bind) = self.store.sign_pq_bind(&secret, &user_id) else { return };
        let flags = self.pq_flags();
        let now = now_ms() as i64;
        let mut targets = Vec::new();
        for (peer, _) in self.store.session_base_keys() {
            if targets.len() >= ANNOUNCE_PER_PASS {
                break;
            }
            let Ok(name) = peer.name() else { continue };
            if self.pq.id.acked.get(&name) == Some(&flags) || self.pq.id.announced_at.get(&name).is_some_and(|t| now - t < ANNOUNCE_GAP_MS) {
                continue;
            }
            let Some(pin) = self.pinned_identity(&peer) else { continue };
            if Some(&peer) == self.local().ok().as_ref() || !self.store.has_session_with(&peer, &pin) {
                continue;
            }
            targets.push((name, peer));
        }
        let content = Content::PqIdentity { pq_public: secret.public().as_bytes().to_vec(), bind, flags };
        for (name, peer) in targets {
            if self.send_content(std::slice::from_ref(&peer), &content).await.is_ok() {
                if self.pq.id.announced_at.len() >= MAX_SESSIONS {
                    let oldest = self.pq.id.announced_at.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone());
                    if let Some(k) = oldest {
                        self.pq.id.announced_at.remove(&k);
                    }
                }
                self.pq.id.announced_at.insert(name, now);
            }
        }
    }

    /// Fetch a device's PQ key from the host (`/pq-identity`), checked against its binding and
    /// against what is anchored or listed. Anchors it as `Directory` when nothing is anchored.
    pub async fn pq_fetch_identity(&mut self, peer: &DeviceAddress) -> Result<Option<PqPublic>, EngineError> {
        let Some(pin) = self.pinned_identity(peer) else { return Ok(None) };
        let v = match self.api.get(&format!("/api/e2ee/pq-identity?user_id={}&device_id={}", enc(&peer.user_id), enc(&peer.device_id))).await {
            Ok(v) => v,
            Err(crate::client::ClientError::Status { status: 404 | 405, .. }) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let b = |val: &serde_json::Value| val.as_str().and_then(|s| B64.decode(s).ok());
        let (Some(pk), Some(bind)) = (b(&v["pq_public"]), b(&v["pq_bind"])) else { return Ok(None) };
        let Some(key) = PqPublic::decode(&pk).filter(|k| k.verify_bind(&peer.user_id, &pin, &bind)) else { return Err(EngineError::Protocol("PQ key binding")) };
        if self.pq.listed.get(&pin).is_some_and(|id| *id != key.id()) {
            return Err(EngineError::IdentityChanged(peer.user_id.clone()));
        }
        match self.pq_anchor_key(&peer.user_id, &pin, &key, AnchorSource::Directory, 0) {
            AnchorOutcome::Conflict => Err(EngineError::IdentityChanged(peer.user_id.clone())),
            // Not anchored (unknown device, or its account past the device limit): fail closed.
            AnchorOutcome::Refused => Err(EngineError::Protocol(PQ_TABLE_FULL)),
            _ => Ok(Some(key)),
        }
    }

    /// What goes into the key backup: our PQ identity and the anchors.
    pub(super) fn pq_backup_sections(&self, out: &mut Vec<u8>) {
        // Unreadable here: carried as it is (a restore of it is refused), never as "none".
        if let Some(raw) = &self.pq.identity_raw {
            accounts::write_section(out, SECTION_PQ_IDENTITY, raw);
        } else {
            let mut id = PqIdentityState::default();
            id.seed = self.pq.id.seed;
            id.created_at = self.pq.id.created_at;
            accounts::write_section(out, SECTION_PQ_IDENTITY, &PqState::versioned(&id));
        }
        accounts::write_section(out, SECTION_PQ_ANCHORS, &self.pq.export_anchors());
    }

    /// The other side of [`Self::pq_backup_sections`]: the identity comes back (the host and
    /// peers are told again), anchors are merged in. Merging never replaces an anchored key
    /// with another, and sources and flags only grow.
    /// Whether a backup's PQ sections (in `tail`) all decode.
    pub(super) fn pq_backup_readable(tail: &[u8]) -> bool {
        let sections = accounts::read_sections(tail).unwrap_or_default();
        let find = |tag: u8| sections.iter().find(|(t, _)| *t == tag).map(|(_, b)| *b);
        let st = PqState::import(find(SECTION_PQ_IDENTITY), find(SECTION_PQ_ANCHORS));
        st.identity_raw.is_none() && st.anchors_raw.is_none()
    }

    pub(super) fn pq_apply_backup(&mut self, sections: &[(u8, &[u8])]) {
        let find = |tag: u8| sections.iter().find(|(t, _)| *t == tag).map(|(_, b)| *b);
        let mut restored = PqState::import(find(SECTION_PQ_IDENTITY), find(SECTION_PQ_ANCHORS));
        // An unreadable PQ section in the backup switches that part of the PQ state off (kept
        // byte for byte); the rest of the restore is not affected.
        if restored.identity_raw.is_some() {
            self.pq.identity_raw = restored.identity_raw.take();
            self.pq.id = PqIdentityState::default();
        }
        if restored.anchors_raw.is_some() {
            self.pq.anchors_raw = restored.anchors_raw.take();
            return;
        }
        if self.pq.anchors_raw.is_some() {
            return;
        }
        if restored.id.seed.is_some() && self.pq.identity_raw.is_none() {
            self.pq.id.seed = restored.id.seed;
            self.pq.id.created_at = restored.id.created_at;
            self.pq.id.server_has_key = false;
            self.pq.id.prekeys_signed = false;
            self.pq.id.acked.clear();
        }
        let anchors = std::mem::take(&mut restored.anchors);
        // The backup's slots were this account's own (bounded when they were made); this
        // device's own slot wins where both have one, and nothing is dropped from either.
        for (ik, a) in anchors.anchors {
            match self.pq.anchors.anchors.get_mut(&ik) {
                Some(cur) if cur.pq == a.pq && cur.user_id == a.user_id => {
                    cur.source = cur.source.max(a.source);
                    cur.flags |= a.flags;
                    if cur.conflict.is_none() {
                        cur.conflict = a.conflict;
                    }
                }
                Some(cur) => {
                    cur.flags |= a.flags;
                    if cur.conflict.is_none() {
                        cur.conflict = a.conflict;
                    }
                }
                None => {
                    self.pq.anchors.anchors.insert(ik, a);
                }
            }
        }
        // Every tombstone is kept (a requirement is never dropped); the per-account limit then
        // refuses that account's new devices until the user resets.
        for (ik, t) in anchors.tombs {
            if !self.pq.anchors.anchors.contains_key(&ik) {
                self.pq.anchors.tombs.entry(ik).and_modify(|cur| cur.flags |= t.flags).or_insert(t);
            }
        }
        let own = self.store.identity_key();
        PqState::merge_legacy(&mut self.pq.anchors, anchors.legacy, Some(&own));
    }

    /// The (user, EC key, PQ key) of every listed device on both sides of a v3 comparison.
    pub(super) fn pq_device_keys(&self, identity_keys: &[Vec<u8>]) -> Vec<pq::DeviceKeys> {
        let own_ik = self.store.identity_key();
        let own = self.pq.id.seed.map(|s| PqSecret::from_seed(s).public());
        let set: BTreeSet<&Vec<u8>> = identity_keys.iter().collect();
        // A device in conflict counts with the key it now offers: the number then shows that key,
        // and comparing it is what replaces the old anchor (`pq_mark_verified`).
        let current = |ik: &Vec<u8>| match self.pq_conflict(ik) {
            Some(c) => PqPublic::decode(&c.offered),
            None => self.pq_anchor(ik),
        };
        set.into_iter().map(|ik| pq::DeviceKeys { ec_identity_key: ik.clone(), pq: if *ik == own_ik { own.clone() } else { current(ik) } }).collect()
    }
}

/// The `pq_signature` of a served record (bounded before decoding).
pub(super) fn pq_row_sig(row: &serde_json::Value) -> Option<Vec<u8>> {
    row["pq_signature"].as_str().filter(|s| s.len() <= 4 * pq::DSA_SIGNATURE_LEN.div_ceil(3) + 4).and_then(|s| B64.decode(s).ok())
}

fn hex32(h: &str) -> Option<[u8; 32]> {
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}
