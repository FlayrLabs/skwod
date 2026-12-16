//! The server's post-quantum instance key, as the engine holds it (docs/SECURITY.md,
//! "Post-quantum server identity").
//!
//! The app pins the key's id for the workspace ([`Engine::set_pinned_pq_instance`]; from an
//! invite's `q=`, a v2 pairing code, the owner's endorsement or the first host proof). From then
//! on every record the Ed25519 instance key signs for this engine (the sealed-sender root binding,
//! owner attestations, the instance-owner record) must ALSO carry a valid `pq_signature` by that
//! key, or it is refused: a server that drops the field, or presents another key, does not fall
//! back to the Ed25519 signature alone. With no pin, nothing changes (an older server).
//!
//! Persisted in its own section, versioned; a present section that does not read makes the whole
//! state unreadable (never "no pin").

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use skwod_crypto::pq::{PqPublic, PqSecret, PQ_PUBLIC_LEN};
use skwod_crypto::DeviceAddress;

use super::pq::AnchorSource;
use super::trust::OwnerSource;
use super::{now_ms, Content, Engine, EngineError};

/// Engine-state section of the pinned PQ instance key.
pub(super) const SECTION_INSTANCE_PQ: u8 = 0xB0;
const V1: u8 = 1;
const NONE: u8 = 0;
const ID_ONLY: u8 = 1;
const ID_AND_KEY: u8 = 2;
/// A pin is required but its id is not known here (after an unreadable section was set aside):
/// nothing is accepted until the app sets the pin again.
const AWAITING: u8 = 3;

/// Engine-state section of what peers said about the pinned key (`HostPqChecks`).
pub(super) const SECTION_INSTANCE_PQ_CHECKS: u8 = 0xB1;
/// How often the same peer is told our pinned key again.
const TELL_GAP_MS: i64 = 24 * 3_600_000;
/// Peers told per maintenance pass, and peers remembered as told.
const TELL_PER_PASS: usize = 64;
const MAX_TOLD: usize = 8192;

/// What other devices said about the pinned key, over sessions: a space owner's endorsement of
/// it, or a device that pinned ANOTHER key for this server. Such a report blocks (the engine
/// accepts nothing under the pin until the person resolves it) only when it comes from one of
/// the account's own verified devices or carries a valid endorsement of that other key by an
/// independently pinned space owner; from anyone else it is a warning. The person can keep the
/// pin either way: a warning is dismissed (and the same report from the same member is not shown
/// again); a blocking report is resolved only from the confirmed block screen, and is never
/// suppressed (sent again, it blocks again).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct HostPqChecks {
    /// The pinned key id a space owner (pinned here independently) endorsed with its own
    /// anchored PQ key. Kept only while it is the pin.
    pub(super) endorsed: Option<[u8; 32]>,
    /// The first BLOCKING report of another key (own device, or owner-endorsed).
    pub(super) conflict: Option<HostPqConflict>,
    /// The first report of another key from anyone else: a warning only.
    pub(super) warning: Option<HostPqConflict>,
    /// Warnings the person dismissed, by (other key id, reporting account, trust class): only a
    /// warning of the same class, key and account is ignored after this. Blocking reports are
    /// never matched against it.
    pub(super) dismissed: Vec<DismissedReport>,
    /// Who was told which key when (not persisted: a restart tells them again).
    #[serde(skip)]
    told: BTreeMap<String, ([u8; 32], i64)>,
    /// A present section that did not decode, kept byte for byte and written back as it was
    /// (as the PQ identity and anchor sections are). While set, the pin is treated as held by a
    /// report nobody can see: nothing is accepted under it, told or dismissed.
    #[serde(skip)]
    pub(super) raw: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct HostPqConflict {
    pub user_id: String,
    pub device_id: String,
    pub pq_id: [u8; 32],
    pub at: i64,
    /// Reported by a space owner, with a valid endorsement of the other key.
    pub by_owner: bool,
}

/// A dismissed report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct DismissedReport {
    pub pq_id: [u8; 32],
    pub user_id: String,
    /// `REPORT_WARNING`: another member's report (the only class that is ever dismissed).
    pub class: u8,
}

/// The trust class of a report from another member (advisory).
pub(crate) const REPORT_WARNING: u8 = 1;

/// Dismissed reports kept (oldest dropped first).
const MAX_DISMISSED: usize = 16;

impl HostPqChecks {
    pub(super) fn export(&self) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.clone();
        }
        let mut out = vec![V1];
        out.extend(postcard::to_stdvec(self).unwrap_or_default());
        out
    }

    /// Absent: nothing said yet. Never fails: a present section that does not decode is kept
    /// as `raw` (so a recorded conflict is never lost, and the device state still loads).
    pub(super) fn import(body: Option<&[u8]>) -> Self {
        Self::decode(body).unwrap_or_else(|()| Self { raw: body.map(<[u8]>::to_vec), ..Self::default() })
    }

    fn decode(body: Option<&[u8]>) -> Result<Self, ()> {
        let Some(body) = body else { return Ok(Self::default()) };
        let (&v, rest) = body.split_first().ok_or(())?;
        if v != V1 {
            return Err(());
        }
        match postcard::take_from_bytes::<Self>(rest) {
            Ok((checks, [])) => Ok(checks),
            _ => Err(()),
        }
    }
}

/// The pin: the key's id, and the key itself once fetched and matched against the id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InstancePq {
    id: Option<[u8; 32]>,
    key: Option<PqPublic>,
    /// A present section that did not decode, kept byte for byte and written back as it was.
    /// While set, a pin is assumed (nothing is accepted without the PQ co-signature, and no
    /// co-signature can be checked): it is never treated as "no pin", nor replaced.
    raw: Option<Vec<u8>>,
    /// See `AWAITING`.
    awaiting: bool,
}

impl InstancePq {
    pub(super) fn export(&self) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.clone();
        }
        match (&self.id, &self.key) {
            (None, _) if self.awaiting => vec![V1, AWAITING],
            (None, _) => vec![V1, NONE],
            (Some(id), None) => [&[V1, ID_ONLY][..], id].concat(),
            (Some(id), Some(key)) => [&[V1, ID_AND_KEY][..], id, key.as_bytes()].concat(),
        }
    }

    /// Default for an absent section (a state from before). Never fails: a present one that does
    /// not read, or whose key does not match its id, is kept as `raw`.
    pub(super) fn import(body: Option<&[u8]>) -> Self {
        Self::decode(body).unwrap_or_else(|()| Self { raw: body.map(<[u8]>::to_vec), ..Self::default() })
    }

    fn decode(body: Option<&[u8]>) -> Result<Self, ()> {
        let Some(body) = body else { return Ok(Self::default()) };
        let (head, rest) = body.split_first_chunk::<2>().ok_or(())?;
        let [v, kind] = *head;
        if v != V1 {
            return Err(());
        }
        match kind {
            NONE if rest.is_empty() => Ok(Self::default()),
            AWAITING if rest.is_empty() => Ok(Self { awaiting: true, ..Self::default() }),
            ID_ONLY => Ok(Self { id: Some(rest.try_into().map_err(|_| ())?), ..Self::default() }),
            ID_AND_KEY if rest.len() == 32 + PQ_PUBLIC_LEN => {
                let id: [u8; 32] = rest[..32].try_into().map_err(|_| ())?;
                let key = PqPublic::decode(&rest[32..]).ok_or(())?;
                if key.id() != id {
                    return Err(());
                }
                Ok(Self { id: Some(id), key: Some(key), ..Self::default() })
            }
            _ => Err(()),
        }
    }

    pub(super) fn is_pinned(&self) -> bool {
        self.id.is_some() || self.raw.is_some() || self.awaiting
    }

    pub(super) fn is_unreadable(&self) -> bool {
        self.raw.is_some()
    }
}

/// Does `v["pq_signature"]` verify over `msg` under `key`, bound to the Ed25519 `instance_key`?
pub(super) fn cosigned(key: &PqPublic, instance_key: &[u8], msg: &[u8], v: &serde_json::Value) -> bool {
    v["pq_signature"].as_str().and_then(|s| B64.decode(s).ok()).is_some_and(|sig| skwod_crypto::instance::pq_verify(key, instance_key, msg, &sig))
}

impl Engine {
    /// Pin the server's post-quantum instance key by its id (32 bytes). Changing it drops the
    /// sealed-sender root accepted under the old one, as changing the Ed25519 pin does.
    /// Refused (nothing changes) while either stored section is unreadable.
    pub fn set_pinned_pq_instance(&mut self, id: [u8; 32]) {
        if self.host_pq_unreadable() {
            return;
        }
        if self.instance_pq.id != Some(id) {
            self.instance_pq = InstancePq { id: Some(id), ..InstancePq::default() };
            // A new pin (the person's own decision): what was said about the old one goes.
            self.host_pq_checks = HostPqChecks::default();
            self.trust_root = None;
            self.cert = None;
        }
    }

    /// The person confirmed forgetting the host's post-quantum key: the pin goes, with the
    /// sealed-sender root accepted under it (the next one is accepted under the next pin).
    /// Refused while either stored section is unreadable.
    pub fn clear_pinned_pq_instance(&mut self) {
        if self.host_pq_unreadable() {
            return;
        }
        if self.instance_pq != InstancePq::default() || self.host_pq_checks != HostPqChecks::default() {
            self.instance_pq = InstancePq::default();
            self.host_pq_checks = HostPqChecks::default();
            self.trust_root = None;
            self.cert = None;
        }
    }

    /// The pinned PQ instance key id, if any (`None` also while unreadable: see
    /// [`Self::host_pq_unreadable`]).
    pub fn pinned_pq_instance(&self) -> Option<[u8; 32]> {
        self.instance_pq.id
    }

    /// Part of `pq_reset_unreadable` (the user's explicit confirmation): an unreadable pin or
    /// checks section goes. Until the app sets the pin again from its own store, nothing is
    /// accepted under it.
    pub(super) fn host_pq_reset_unreadable(&mut self) {
        if self.host_pq_unreadable() {
            // A pin stays required (never "no pin" until the person forgets the host's key).
            self.instance_pq = InstancePq { awaiting: true, ..InstancePq::default() };
            self.host_pq_checks = HostPqChecks::default();
            self.trust_root = None;
            self.cert = None;
        }
    }

    /// A stored pin or checks section did not decode: post-quantum checks of the host fail
    /// closed until it is repaired. Reported in `pq_status().unreadable`.
    pub fn host_pq_unreadable(&self) -> bool {
        self.instance_pq.is_unreadable() || self.host_pq_checks.raw.is_some()
    }

    /// The pinned PQ key itself: cached, or fetched from `/api/instance/identity` and kept only
    /// if it matches the pinned id. `Ok(None)` when nothing is pinned; an error when something is
    /// pinned and the server does not serve that key.
    pub(super) async fn pq_instance_key(&mut self) -> Result<Option<PqPublic>, EngineError> {
        if self.host_pq_unreadable() {
            return Err(EngineError::Protocol(super::pq::PQ_UNREADABLE));
        }
        let Some(id) = self.instance_pq.id else {
            if self.instance_pq.awaiting {
                return Err(EngineError::Protocol("the host's post-quantum key must be set again"));
            }
            return Ok(None);
        };
        if self.host_pq_checks.conflict.is_some() {
            return Err(EngineError::Protocol("another device holds a different post-quantum key for this server"));
        }
        if let Some(key) = &self.instance_pq.key {
            return Ok(Some(key.clone()));
        }
        let v = self.sealed_api.get("/api/instance/identity").await?;
        let key = v["pq_instance_key"].as_str().and_then(|s| B64.decode(s).ok()).and_then(|b| PqPublic::decode(&b));
        match key {
            Some(key) if key.id() == id => {
                self.instance_pq.key = Some(key.clone());
                Ok(Some(key))
            }
            _ => Err(EngineError::Protocol("server post-quantum identity does not match the pinned key")),
        }
    }

    /// With a PQ key pinned: does `v` carry a valid co-signature of `msg`? Without one: true.
    /// Uses the cached key only (callers that may fetch use [`Self::pq_instance_key`] first); a
    /// pin with no key at hand fails closed.
    pub(super) fn pq_cosign_ok(&self, instance_key: &[u8], msg: &[u8], v: &serde_json::Value) -> bool {
        if !self.instance_pq.is_pinned() {
            return true;
        }
        !self.host_pq_unreadable() && self.host_pq_checks.conflict.is_none() && self.instance_pq.key.as_ref().is_some_and(|key| cosigned(key, instance_key, msg, v))
    }
}

impl Engine {
    /// `(owner endorsed the pinned key, BLOCKING report of another key, report that is only a
    /// warning)`; a report is `(account, other key id)`.
    #[allow(clippy::type_complexity)]
    pub fn host_pq_checks(&self) -> (bool, Option<(String, [u8; 32])>, Option<(String, [u8; 32])>) {
        let c = &self.host_pq_checks;
        let r = |r: &Option<HostPqConflict>| r.as_ref().map(|r| (r.user_id.clone(), r.pq_id));
        (c.endorsed.is_some() && c.endorsed == self.instance_pq.id, r(&c.conflict), r(&c.warning))
    }

    /// Dismiss the warning that was shown: `user_id` reported `pq_id`. Refused (false) when the
    /// current warning is not that one. The pin stays; the same report is not shown again.
    pub fn dismiss_host_pq_warning(&mut self, user_id: &str, pq_id: [u8; 32]) -> bool {
        let c = &mut self.host_pq_checks;
        if !c.warning.as_ref().is_some_and(|w| w.user_id == user_id && w.pq_id == pq_id) {
            return false;
        }
        c.warning = None;
        let entry = DismissedReport { pq_id, user_id: user_id.to_string(), class: REPORT_WARNING };
        if !c.dismissed.contains(&entry) {
            if c.dismissed.len() >= MAX_DISMISSED {
                c.dismissed.remove(0);
            }
            c.dismissed.push(entry);
        }
        true
    }

    /// From the confirmed block screen: keep the pinned key after the blocking report that was
    /// shown (`user_id` reported `pq_id`). Refused (false) when the current one differs. Nothing
    /// is suppressed: the same report sent again blocks again.
    pub fn keep_pin_after_host_pq_conflict(&mut self, user_id: &str, pq_id: [u8; 32]) -> bool {
        let c = &mut self.host_pq_checks;
        if !c.conflict.as_ref().is_some_and(|w| w.user_id == user_id && w.pq_id == pq_id) {
            return false;
        }
        c.conflict = None;
        true
    }

    /// A space owner pinned here independently of the server's own word (`InstanceSigned`
    /// pins are the server's word, so they do not count).
    fn is_independent_owner(&self, user_id: &str) -> bool {
        self.expected_provisioner.iter().any(|(server, owner)| owner == user_id && self.owner_sources.get(server).is_some_and(|s| *s != OwnerSource::InstanceSigned))
    }

    /// Tell the devices we hold sessions with which PQ key we pinned for this server (with our
    /// endorsement of it when this account owns a space here). Called from key maintenance.
    pub(super) async fn host_pq_tell(&mut self) {
        let (Some(id), Some(instance_key), Some(user_id)) = (self.instance_pq.id, self.pinned_instance_key.clone(), self.user_id.clone()) else { return };
        if self.host_pq_checks.conflict.is_some() || self.host_pq_unreadable() {
            return;
        }
        let endorsement = match self.pq.id.seed {
            Some(seed) if self.is_independent_owner(&user_id) => {
                PqSecret::from_seed(seed).cosign(&skwod_crypto::instance::pq_endorsement_message(&instance_key, &id, &user_id), &self.store.identity_key())
            }
            _ => Vec::new(),
        };
        let local = self.local().ok();
        let now = now_ms() as i64;
        let mut targets = Vec::new();
        for (peer, _) in self.store.session_base_keys() {
            if targets.len() >= TELL_PER_PASS {
                break;
            }
            let Ok(name) = peer.name() else { continue };
            if self.host_pq_checks.told.get(&name).is_some_and(|(told, at)| *told == id && now - at < TELL_GAP_MS) {
                continue;
            }
            let Some(pin) = self.pinned_identity(&peer) else { continue };
            if Some(&peer) == local.as_ref() || !self.store.has_session_with(&peer, &pin) {
                continue;
            }
            targets.push((name, peer));
        }
        let content = Content::HostPqKey { instance_key, pq_id: id, endorsement };
        for (name, peer) in targets {
            if self.send_content(std::slice::from_ref(&peer), &content).await.is_ok() {
                let told = &mut self.host_pq_checks.told;
                if told.len() >= MAX_TOLD && !told.contains_key(&name) {
                    if let Some(oldest) = told.iter().min_by_key(|(_, (_, t))| *t).map(|(k, _)| k.clone()) {
                        told.remove(&oldest);
                    }
                }
                told.insert(name, (id, now));
            }
        }
    }

    /// `Content::HostPqKey` from `sender`: the PQ key it pinned for the server with Ed25519 key
    /// `instance_key`. Counted only from a device whose own PQ key is anchored here from a
    /// session or better, and only for OUR server. Never pins anything: the same key as our pin
    /// may be marked endorsed (by a space owner's valid signature); another key blocks when the
    /// sender is one of our own verified devices or an independently pinned space owner whose
    /// endorsement of that key holds, and is a warning otherwise.
    pub(super) fn on_host_pq_key(&mut self, sender: &DeviceAddress, instance_key: Vec<u8>, pq_id: [u8; 32], endorsement: Vec<u8>) {
        let Some(pin) = self.instance_pq.id else { return };
        // Unreadable stored anchors or checks: nothing a peer says can be weighed or kept.
        if self.host_pq_unreadable() || self.pq.anchors_raw.is_some() {
            return;
        }
        if self.pinned_instance_key.as_deref() != Some(instance_key.as_slice()) {
            return;
        }
        let Some(ik) = self.pinned_identity(sender) else { return };
        if !self.store.has_session_with(sender, &ik) {
            return;
        }
        // The sender's own PQ key must be settled: a slot with a different key offered for it
        // (awaiting the person's decision) counts for nothing here.
        let Some(anchor) = self.pq.anchors.anchors.get(&ik).filter(|a| a.source >= AnchorSource::Session && a.user_id == sender.user_id && a.conflict.is_none()) else {
            return;
        };
        let Some(sender_pq) = PqPublic::decode(&anchor.pq) else { return };
        let endorsed = !endorsement.is_empty()
            && self.is_independent_owner(&sender.user_id)
            && sender_pq.verify_cosign(&skwod_crypto::instance::pq_endorsement_message(&instance_key, &pq_id, &sender.user_id), &ik, &endorsement);
        if pq_id == pin {
            if endorsed {
                self.host_pq_checks.endorsed = Some(pin);
            }
            return;
        }
        let own_device = self.user_id.as_deref() == Some(sender.user_id.as_str()) && self.siblings.get(&sender.device_id) == Some(&ik);
        let report = HostPqConflict { user_id: sender.user_id.clone(), device_id: sender.device_id.clone(), pq_id, at: now_ms() as i64, by_owner: endorsed };
        if own_device || endorsed {
            if self.host_pq_checks.conflict.is_none() {
                self.host_pq_checks.conflict = Some(report);
                // Nothing more is accepted under the pin until the person resolves it.
                self.trust_root = None;
                self.cert = None;
            }
        } else if self.host_pq_checks.warning.is_none()
            && !self.host_pq_checks.dismissed.iter().any(|d| d.class == REPORT_WARNING && d.pq_id == pq_id && d.user_id == sender.user_id)
        {
            self.host_pq_checks.warning = Some(report);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skwod_crypto::pq::PqSecret;

    #[test]
    fn the_section_is_versioned_and_strict() {
        let key = PqSecret::from_seed([1; 32]).public();
        let id = key.id();
        for pin in [InstancePq::default(), InstancePq { id: Some(id), ..InstancePq::default() }, InstancePq { id: Some(id), key: Some(key.clone()), ..InstancePq::default() }, InstancePq { awaiting: true, ..InstancePq::default() }] {
            assert_eq!(InstancePq::import(Some(&pin.export())), pin);
        }
        assert_eq!(InstancePq::import(None), InstancePq::default(), "absent: an older state");
        let good = InstancePq { id: Some(id), key: Some(key.clone()), ..InstancePq::default() }.export();
        let mut v2 = good.clone();
        v2[0] = 2;
        let other = PqSecret::from_seed([2; 32]).public();
        let mismatched = [&[V1, ID_AND_KEY][..], &id, other.as_bytes()].concat();
        for bad in [vec![], vec![V1], v2, good[..good.len() - 1].to_vec(), [&good[..], &[0]].concat(), vec![V1, ID_ONLY, 1, 2], vec![V1, NONE, 0], vec![V1, AWAITING, 0], vec![V1, 9], mismatched] {
            // Kept byte for byte and written back; a pin is assumed, never "no pin".
            let kept = InstancePq::import(Some(&bad));
            assert!(kept.is_unreadable() && kept.is_pinned() && kept.id.is_none(), "{:?}", &bad[..bad.len().min(4)]);
            assert_eq!(kept.export(), bad);
        }
    }

    #[test]
    fn the_checks_section_is_versioned_and_strict() {
        let r = HostPqConflict { user_id: "u".into(), device_id: "d".into(), pq_id: [2; 32], at: 5, by_owner: true };
        let mut c = HostPqChecks { endorsed: Some([1; 32]), conflict: Some(r.clone()), warning: Some(r), dismissed: vec![DismissedReport { pq_id: [4; 32], user_id: "w".into(), class: REPORT_WARNING }], told: BTreeMap::new(), raw: None };
        c.told.insert("x".into(), ([3; 32], 1));
        let back = HostPqChecks::import(Some(&c.export()));
        assert_eq!(back.told.len(), 0, "who was told is not kept");
        c.told.clear();
        assert_eq!(back, c);
        assert_eq!(HostPqChecks::import(None), HostPqChecks::default());
        let good = c.export();
        let mut v2 = good.clone();
        v2[0] = 2;
        for bad in [vec![], v2, good[..good.len() - 1].to_vec(), [&good[..], &[0]].concat()] {
            let kept = HostPqChecks::import(Some(&bad));
            assert!(kept.raw.is_some() && kept.conflict.is_none());
            assert_eq!(kept.export(), bad);
        }
    }

    #[test]
    fn cosignatures_are_checked_under_the_pinned_key() {
        let s = PqSecret::from_seed([1; 32]);
        let (_, ed) = skwod_crypto::instance::generate();
        let msg = b"record";
        let sig = B64.encode(skwod_crypto::instance::pq_sign(&s, &ed, msg));
        let v = serde_json::json!({ "pq_signature": sig });
        assert!(cosigned(&s.public(), &ed, msg, &v));
        assert!(!cosigned(&s.public(), &ed, b"other", &v));
        assert!(!cosigned(&PqSecret::from_seed([2; 32]).public(), &ed, msg, &v));
        assert!(!cosigned(&s.public(), &ed, msg, &serde_json::json!({})), "missing: refused");
    }
}
