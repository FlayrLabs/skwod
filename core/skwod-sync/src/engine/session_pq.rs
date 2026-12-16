//! Post-quantum session proof: every libsignal session with a device whose PQ key is anchored
//! here is bound to that key before anything that arrives on it is acted on (docs/SECURITY.md →
//! "Post-quantum session proof"; primitives in `skwod_crypto::pq::SessionChallenge`).
//!
//! The identity key alone authenticates nothing once EC is taken as broken: anyone can open a
//! PreKey session as any device whose identity key they know. So a session counts only when the
//! peer has shown that it holds the ML-KEM half of the PQ key this device anchored for it:
//!
//! 1. The side that has not yet confirmed the peer on a session sends `PqChallenge`: an ML-KEM
//!    encapsulation to the peer's anchored key, naming the session by the hash of its base key.
//! 2. The peer answers `PqProof` only for a session it is part of (it set it up, or took it as
//!    responder) and only when the challenge arrived on that very session: an HMAC, under a key
//!    from the decapsulated secret, over the session's base key, both addresses, both identity
//!    keys, both PQ key ids, the ciphertext and the responder's Kyber prekey. Either side could
//!    have made that MAC, so it proves nothing to anyone else (deniable).
//! 3. The challenger checks it; the session is then proven.
//!
//! Who has to confirm whom:
//! - the responder of a new session always confirms the initiator;
//! - the initiator confirms the responder only when the prekey bundle it used was not
//!   co-signed under the peer's anchored key (an older host does not relay co-signatures);
//! - a session that already existed when this build first ran ("grandfathered") is challenged
//!   opportunistically, with nothing held, until [`GRANDFATHER_MS`] has passed or the app was
//!   updated again; from then on it is treated as any unproven session.
//!
//! Until a session is proven, everything that arrives on it (but the challenge and the proof
//! themselves) is held: kept on disk, not shown, not acted on, within the peer account's own share
//! ([`MAX_HELD_PER_PEER`]), and each session within its own part of it
//! ([`MAX_HELD_PER_SESSION`]). Past either, only the new message is refused, with a notice:
//! nothing held is evicted and the session stays pending (its proof may still come). Nothing but a challenge or a proof is sent on it either: a send to
//! the peer retires it and sets up a fresh session from the peer's co-signed bundle (a bundle
//! that is not co-signed under the anchored key is refused). A proof releases what was held, in
//! order. A wrong proof (on the session it is for) drops it, retires the session and tells the
//! user; so does no proof within [`PENDING_FAIL_MS`] (the challenge is sent again every
//! [`RESEND_MS`]; the user is told after [`UNANSWERED_MS`]).
//!
//! A peer with no anchored PQ key (an older app) is not challenged: its sessions are classical,
//! as before. A proof never changes how strongly the peer's key is anchored.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use skwod_crypto::pq::{PqPublic, PqSecret, SessionChallenge, SessionTranscript};
use skwod_crypto::DeviceAddress;
use zeroize::Zeroize;

use super::{now_ms, Content, Engine, SecurityNotice};

/// A send refused because the device has not yet confirmed its session: retryable (it waits).
pub const SESSION_UNCONFIRMED: &str = "this device has not confirmed its session yet";
/// A send refused because the device's session failed its proof: not retried.
pub const SESSION_FAILED: &str = "this device did not confirm its session";

/// Engine-state section: session records and what is held for unproven sessions.
pub(super) const SECTION_SESSION_PQ: u8 = 0xB3;
const SECTION_MAGIC: &[u8; 4] = b"SKSP";
const SECTION_V1: u8 = 1;

/// A grandfathered session is held to the full rule after this long.
pub(super) const GRANDFATHER_MS: i64 = 30 * 24 * 3_600_000;
/// An unanswered challenge is sent again this often.
pub(super) const RESEND_MS: i64 = 6 * 3_600_000;
/// No proof this long after the first challenge: the user is told.
pub(super) const UNANSWERED_MS: i64 = 24 * 3_600_000;
/// An unproven session that holds content fails this long after the content arrived (or after
/// it was recorded): what it holds is dropped and the user told. A peer that is online answers
/// within one sync; this bounds what an impostor can keep held.
pub(super) const PENDING_FAIL_MS: i64 = 72 * 3_600_000;
/// Held content per peer account (all its devices and sessions): each peer has its own share,
/// so no one peer can use up the room of the others.
pub(super) const MAX_HELD_PER_PEER: usize = 64;
pub(super) const MAX_HELD_BYTES_PER_PEER: usize = 256 * 1024;
/// Each session's own part of its account's share: one unproven session cannot use it all.
pub(super) const MAX_HELD_PER_SESSION: usize = 16;
pub(super) const MAX_HELD_BYTES_PER_SESSION: usize = 64 * 1024;
/// And in all (a bound on memory and disk).
pub(super) const MAX_HELD_TOTAL: usize = 4096;
pub(super) const MAX_HELD_BYTES_TOTAL: usize = 16 * 1024 * 1024;
/// Session records kept per peer device, and peers recorded.
const MAX_RECORDS_PER_PEER: usize = 6;
const MAX_PEERS: usize = 8192;
/// A challenge that could not be sent is tried again no sooner than this, and at most this many
/// go out in one pass, the longest waiting first.
const RETRY_MS: i64 = 60 * 1000;
const MAX_CHALLENGES_PER_PASS: usize = 64;

/// This device's part in a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Role {
    /// It set the session up from the peer's prekey bundle.
    Initiator,
    /// It took the session from the peer's PreKey message.
    Responder,
    /// The session existed when this build first ran: neither side knows the roles or the Kyber
    /// prekey, so the transcript names the addresses in sorted order and no prekey.
    Legacy,
}

/// Where the PEER stands on a session, as this device sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Standing {
    /// Confirmed (a proof, or a co-signed bundle this device set the session up from).
    Proven,
    /// Waiting for a proof: what arrives is held.
    Pending,
    /// Existed before this build: challenged, nothing held until `since + GRANDFATHER_MS` or
    /// another app version.
    Grandfathered { since: i64 },
    /// No PQ key anchored for the peer when the session was set up: an older app, as before.
    Classical,
    /// A proof failed, or none came: nothing from this session is accepted.
    Failed,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Outstanding {
    pub ct_hash: [u8; 32],
    /// The ML-KEM shared secret (zeroized on drop).
    pub secret: [u8; 32],
    pub first_at: i64,
    pub sent_at: i64,
    /// The ciphertext, for a re-send (a fresh one would need a fresh secret, which is fine, but
    /// a proof for the first one may be on its way).
    pub ct: Vec<u8>,
}

impl Drop for Outstanding {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct SessionRec {
    pub base_key: Vec<u8>,
    pub role: Role,
    /// SHA-256 of the responder's Kyber prekey (zeros for `Legacy`).
    pub kyber_hash: [u8; 32],
    pub standing: Standing,
    pub at: i64,
    /// A challenge of ours on this session that is not answered yet.
    pub challenge: Option<Outstanding>,
    /// This session replaced an earlier one (the peer started over): once proven, what we
    /// handed the peer goes out again (`forget_holder`).
    pub replaced: bool,
    /// The "no proof yet" notice was raised.
    pub told: bool,
    /// The peer had no anchored PQ key when the session was recorded (`Classical` then).
    pub born_classical: bool,
}

impl SessionRec {
    pub(super) fn legacy(base_key: Vec<u8>, standing: Standing) -> Self {
        Self { base_key, role: Role::Legacy, kyber_hash: [0; 32], standing, at: now_ms() as i64, challenge: None, replaced: false, told: false, born_classical: true }
    }

    /// Whether this session may be confirmed in the legacy form (sorted addresses, no roles, no
    /// prekey), which one side uses for a session that existed before it ran this build.
    ///
    /// Never for a session the peer started while its PQ key was anchored here: with EC broken,
    /// anyone can start a session with a chosen base key, and a challenge for a victim's
    /// session could be relayed onto it and answered. In the role form the two ends of such a
    /// relay disagree on who started the session (and on the prekey), so the answer does not
    /// verify. A session this device started has a base key of its own making; one recorded
    /// while the peer had no PQ key, or before this build, carries only the trust it had then.
    fn legacy_ok(&self) -> bool {
        self.role == Role::Initiator || self.born_classical
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Held {
    pub peer: DeviceAddress,
    pub base_key_hash: [u8; 32],
    pub plaintext: Vec<u8>,
    pub received_at: i64,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct SessionPqPersist {
    /// Peer address name → its sessions (newest last).
    pub sessions: BTreeMap<String, Vec<SessionRec>>,
    pub held: Vec<Held>,
    /// Sessions that existed when the section was first written were grandfathered.
    pub initialized: bool,
    /// The core version that grandfathered them: another version ends the grace period.
    pub grandfathered_by: String,
    /// Peers told "the hold is full" (one notice until something is released).
    pub full_told: Vec<String>,
}

#[derive(Default)]
pub(super) struct SessionPqState {
    pub p: SessionPqPersist,
    /// A stored section that did not decode, kept byte for byte (written back as is) until the
    /// user's repair (`pq_reset_unreadable`). While set, every session with an anchored peer is
    /// treated as unproven and no challenge is answered.
    pub raw: Option<Vec<u8>>,
    /// A challenge or a proof is being sent, on the session with this base key: it may be an
    /// unproven one, and need not be the current one. Only ever read through
    /// [`Engine::spq_control_for`], which checks it against the message being sealed: a send
    /// given up half way leaves this set, and it must mean nothing for any other message.
    pub control_on: Option<(DeviceAddress, Vec<u8>)>,
    /// When a challenge was last tried (peer and session → time), sent or not: one that can't
    /// be sent waits, and does not take the place of others at every sync. In memory.
    pub tried: BTreeMap<(String, [u8; 32]), i64>,
    /// Behave as a build without session proofs (interop tests only).
    pub off: bool,
    /// The base key of the session the message being handled arrived on (in memory).
    pub arrived_on: Option<Vec<u8>>,
}

impl SessionPqState {
    /// A new device's state: nothing to grandfather.
    pub fn fresh() -> Self {
        let mut st = Self::default();
        st.p.initialized = true;
        st.p.grandfathered_by = core_version().to_string();
        st
    }

    pub fn export(&self) -> Vec<u8> {
        if let Some(raw) = &self.raw {
            return raw.clone();
        }
        let mut out = SECTION_MAGIC.to_vec();
        out.push(SECTION_V1);
        out.extend(postcard::to_stdvec(&self.p).expect("engine state serialization is infallible"));
        out
    }

    /// Absent: nothing yet (the sessions there are grandfathered at load). Present: this
    /// build's magic and version, or it is kept aside byte for byte (never defaulted).
    pub fn import(bytes: Option<&[u8]>) -> Self {
        let Some(bytes) = bytes else { return Self::default() };
        match Self::decode(bytes) {
            Some(p) => Self { p, ..Default::default() },
            None => Self { raw: Some(bytes.to_vec()), ..Default::default() },
        }
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<SessionPqPersist> {
        let body = bytes.strip_prefix(SECTION_MAGIC.as_slice())?.strip_prefix(&[SECTION_V1])?;
        postcard::from_bytes(body).ok()
    }
}

/// What to do with a message that just decrypted.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Admit {
    /// Act on it.
    Deliver,
    /// Kept until the session is proven.
    Held,
    /// Not accepted (a failed session, or the hold is full).
    Refused,
}

fn hash(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The version that grandfathering is bound to.
fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

impl Engine {
    // ---- records ----

    /// The first time this build runs (no section yet): every session that exists now is
    /// grandfathered. Never while a stored section is unreadable.
    pub(super) fn spq_initialize(&mut self) {
        if self.spq.p.initialized || self.spq.raw.is_some() {
            return;
        }
        let now = now_ms() as i64;
        for (peer, base) in self.store.session_base_keys() {
            let Ok(name) = peer.name() else { continue };
            let recs = self.spq.p.sessions.entry(name).or_default();
            if !recs.iter().any(|r| r.base_key == base) {
                recs.push(SessionRec::legacy(base, Standing::Grandfathered { since: now }));
            }
        }
        self.spq.p.initialized = true;
        self.spq.p.grandfathered_by = core_version().to_string();
    }

    fn spq_rec(&self, name: &str, base_key: &[u8]) -> Option<&SessionRec> {
        self.spq.p.sessions.get(name).and_then(|v| v.iter().find(|r| r.base_key == base_key))
    }

    fn spq_rec_mut(&mut self, name: &str, base_key: &[u8]) -> Option<&mut SessionRec> {
        self.spq.p.sessions.get_mut(name).and_then(|v| v.iter_mut().find(|r| r.base_key == base_key))
    }

    fn spq_rec_by_hash(&mut self, name: &str, h: &[u8; 32]) -> Option<&mut SessionRec> {
        self.spq.p.sessions.get_mut(name).and_then(|v| v.iter_mut().find(|r| hash(&r.base_key) == *h))
    }

    fn spq_insert(&mut self, name: String, rec: SessionRec) {
        if !self.spq.p.sessions.contains_key(&name) && self.spq.p.sessions.len() >= MAX_PEERS {
            // Room is made only from peers with nothing pending and nothing held.
            let held: std::collections::HashSet<String> = self.spq.p.held.iter().filter_map(|h| h.peer.name().ok()).collect();
            let victim = self
                .spq
                .p
                .sessions
                .iter()
                .filter(|(n, v)| !held.contains(*n) && v.iter().all(|r| matches!(r.standing, Standing::Proven | Standing::Classical)))
                .min_by_key(|(_, v)| v.iter().map(|r| r.at).max().unwrap_or(0))
                .map(|(n, _)| n.clone());
            // Nothing may go: this session is recorded all the same (the bound is soft rather
            // than a reason to trust a session unrecorded).
            if let Some(v) = victim {
                self.spq.p.sessions.remove(&v);
            }
        }
        let recs = self.spq.p.sessions.entry(name).or_default();
        recs.retain(|r| r.base_key != rec.base_key);
        recs.push(rec);
        while recs.len() > MAX_RECORDS_PER_PEER {
            // The oldest record with nothing outstanding goes; a pending one is kept.
            match recs.iter().position(|r| !matches!(r.standing, Standing::Pending | Standing::Failed)) {
                Some(i) => {
                    recs.remove(i);
                }
                None => {
                    recs.remove(0);
                }
            }
        }
    }

    /// The anchored PQ key of `peer` (by the identity key pinned for it).
    fn spq_anchor_of(&self, peer: &DeviceAddress) -> Option<PqPublic> {
        let pin = self.pinned_identity(peer)?;
        self.pq_anchor(&pin)
    }

    /// Is a grandfathered session past its grace period?
    fn spq_grace_over(&self, since: i64) -> bool {
        now_ms() as i64 - since > GRANDFATHER_MS || self.spq.p.grandfathered_by != core_version()
    }

    /// `sender` just set a session up with a base key this device kept no session for: whatever
    /// is on file under that base key (its standing, what it held, what an announcement on it was
    /// worth) is about a session that is gone, and says nothing about this one.
    /// Base keys are public and (with EC broken) anyone's to use again, so a record left in
    /// place would let a new session pass as the proven one.
    pub(super) fn spq_session_set_up(&mut self, sender: &DeviceAddress, base_key: &[u8]) {
        let Ok(name) = sender.name() else { return };
        let h = hash(base_key);
        if let Some(recs) = self.spq.p.sessions.get_mut(&name) {
            recs.retain(|r| r.base_key != base_key);
        }
        self.spq.p.held.retain(|x| !(x.peer == *sender && x.base_key_hash == h));
        for graded in [&mut self.pq.id.pre_pq_sessions, &mut self.pq.id.initiated] {
            if graded.get(&name).is_some_and(|b| b == base_key) {
                graded.remove(&name);
            }
        }
        self.spq.tried.remove(&(name, h));
    }

    /// The session to put `payload` for `peer` on, if it is a challenge or a proof being sent
    /// (`control_on`) and names that very session. `None`: an ordinary message.
    pub(super) fn spq_control_for(&self, peer: &DeviceAddress, payload: &[u8]) -> Option<Vec<u8>> {
        let (to, base) = self.spq.control_on.as_ref()?;
        let (Some(Content::PqChallenge { base_key_hash, .. }) | Some(Content::PqProof { base_key_hash, .. })) = Content::decode(payload) else { return None };
        (to == peer && hash(base) == base_key_hash).then(|| base.clone())
    }

    /// After this device set a session up from `peer`'s bundle (`ensure_session`):
    /// `cosigned`: the bundle's co-signatures verified under the key anchored for the peer.
    pub(super) fn spq_note_initiated(&mut self, peer: &DeviceAddress, kyber_public: &[u8], cosigned: bool) {
        if self.spq.off {
            return;
        }
        let (Ok(name), Some(base)) = (peer.name(), self.store.session_base_key(peer)) else { return };
        let anchored = self.spq_anchor_of(peer).is_some();
        let standing = if cosigned {
            Standing::Proven
        } else if anchored || self.spq.raw.is_some() {
            Standing::Pending
        } else {
            Standing::Classical
        };
        let rec = SessionRec { base_key: base, role: Role::Initiator, kyber_hash: hash(kyber_public), standing, at: now_ms() as i64, challenge: None, replaced: false, told: false, born_classical: standing == Standing::Classical };
        self.spq_insert(name, rec);
    }

    // ---- receiving ----

    /// A message from `sender` just decrypted on the session with `base_key` (`kyber_prekey`:
    /// set for a PreKey message). Decides whether it is acted on now, and sends a challenge
    /// where one is due.
    pub(super) async fn spq_admit(&mut self, sender: &DeviceAddress, base_key: Option<&[u8]>, kyber_prekey: Option<&[u8]>, replaced: bool, plaintext: &[u8], received_at: i64) -> Admit {
        if self.spq.off {
            return Admit::Deliver;
        }
        // The challenge and the proof are what make a session count: never held.
        if matches!(Content::decode(plaintext), Some(Content::PqChallenge { .. } | Content::PqProof { .. })) {
            return Admit::Deliver;
        }
        let Ok(name) = sender.name() else { return Admit::Refused };
        let anchored = self.spq_anchor_of(sender).is_some();
        let Some(base) = base_key else {
            return if anchored || self.spq.raw.is_some() { Admit::Refused } else { Admit::Deliver };
        };
        // Stored records unreadable: nothing from a peer that may be anchored counts as proven.
        if self.spq.raw.is_some() {
            if !anchored && !self.pq_unverifiable(&self.pinned_identity(sender).unwrap_or_default()) {
                return Admit::Deliver;
            }
            return self.spq_hold(sender, base, plaintext, received_at);
        }
        if self.spq_rec(&name, base).is_none() {
            // A session this device did not set up and has not seen: the peer started it.
            let standing = if anchored { Standing::Pending } else { Standing::Classical };
            let (role, kyber_hash) = match kyber_prekey {
                Some(k) => (Role::Responder, hash(k)),
                // Not a PreKey message, yet no record: nothing says what it is. Unproven.
                None => (Role::Legacy, [0; 32]),
            };
            let rec = SessionRec { base_key: base.to_vec(), role, kyber_hash, standing, at: now_ms() as i64, challenge: None, replaced, told: false, born_classical: !anchored };
            self.spq_insert(name.clone(), rec);
        }
        let rec = self.spq_rec(&name, base).cloned().expect("recorded above");
        match rec.standing {
            Standing::Proven => Admit::Deliver,
            Standing::Classical => {
                // Set up before the peer's PQ key was anchored (its first contact, or an older
                // app since updated): confirmed opportunistically from now on, nothing held.
                if anchored && rec.challenge.is_none() {
                    self.spq_challenge(sender, base).await;
                }
                Admit::Deliver
            }
            Standing::Failed => Admit::Refused,
            Standing::Grandfathered { since } => {
                if anchored && rec.challenge.is_none() {
                    self.spq_challenge(sender, base).await;
                }
                if !anchored || !self.spq_grace_over(since) {
                    Admit::Deliver
                } else {
                    self.spq_hold(sender, base, plaintext, received_at)
                }
            }
            Standing::Pending => {
                if !anchored {
                    // The anchor went away (the user reset this contact's keys): nothing to
                    // challenge against; the session stays unproven.
                    return self.spq_hold(sender, base, plaintext, received_at);
                }
                let admit = self.spq_hold(sender, base, plaintext, received_at);
                if rec.challenge.is_none() {
                    self.spq_challenge(sender, base).await;
                }
                admit
            }
        }
    }

    fn spq_held_bytes(&self, filter: impl Fn(&Held) -> bool) -> (usize, usize) {
        self.spq.p.held.iter().filter(|h| filter(h)).fold((0, 0), |(n, b), h| (n + 1, b + h.plaintext.len()))
    }

    pub(super) fn spq_hold(&mut self, sender: &DeviceAddress, base: &[u8], plaintext: &[u8], received_at: i64) -> Admit {
        let h = hash(base);
        if sender.name().ok().and_then(|n| self.spq_rec(&n, base)).is_some_and(|r| r.standing == Standing::Failed) {
            return Admit::Refused;
        }
        let (n, b) = self.spq_held_bytes(|x| x.peer.user_id == sender.user_id);
        let (tn, tb) = self.spq_held_bytes(|_| true);
        let (sn, sb) = self.spq_held_bytes(|x| x.peer == *sender && x.base_key_hash == h);
        let session_full = sn + 1 > MAX_HELD_PER_SESSION || sb + plaintext.len() > MAX_HELD_BYTES_PER_SESSION;
        let peer_full = n + 1 > MAX_HELD_PER_PEER || b + plaintext.len() > MAX_HELD_BYTES_PER_PEER;
        if session_full || peer_full || tn + 1 > MAX_HELD_TOTAL || tb + plaintext.len() > MAX_HELD_BYTES_TOTAL {
            // The session's part or the account's share is used up: only this message is refused. Nothing held is
            // evicted, and the session stays as it is (pending: its proof may still come and
            // release what it holds). A full share never fails a session.
            let name = sender.user_id.clone();
            if !self.spq.p.full_told.contains(&name) {
                if self.spq.p.full_told.len() >= 256 {
                    self.spq.p.full_told.remove(0);
                }
                self.spq.p.full_told.push(name);
                self.spq_notice("session_hold_full", sender);
            }
            return Admit::Refused;
        }
        // The first message held from this peer: the conversation says it is waiting.
        if !self.spq.p.held.iter().any(|x| &x.peer == sender) {
            self.spq_notice("session_confirming", sender);
        }
        self.spq.p.held.push(Held { peer: sender.clone(), base_key_hash: h, plaintext: plaintext.to_vec(), received_at });
        Admit::Held
    }

    fn spq_notice(&mut self, kind: &str, peer: &DeviceAddress) {
        self.notices.push(SecurityNotice { kind: kind.into(), user_id: peer.user_id.clone(), device_id: peer.device_id.clone(), at_ms: now_ms(), was_verified: false });
    }

    /// The challenge for the session with `peer` whose base key is `base`, and what
    /// is kept until the answer. One sent before is sent again as it was (a proof for it may be
    /// on its way).
    pub(super) fn spq_challenge_content(&self, peer: &DeviceAddress, base: &[u8]) -> Option<(Content, Outstanding)> {
        let name = peer.name().ok()?;
        let anchor = self.spq_anchor_of(peer)?;
        let own = PqSecret::from_seed(self.pq.id.seed?).public();
        if !self.store.keeps_session(peer, base) {
            return None;
        }
        let now = now_ms() as i64;
        let previous = self.spq_rec(&name, base)?.challenge.clone();
        let (ct, secret, first_at) = match previous {
            Some(o) => (o.ct.clone(), o.secret, o.first_at),
            None => {
                let (ct, secret) = anchor.challenge();
                (ct, secret, now)
            }
        };
        let legacy = self.spq_rec(&name, base)?.role == Role::Legacy;
        let content = Content::PqChallenge { base_key_hash: hash(base), ct: ct.clone(), challenger_pq_id: own.id(), legacy };
        Some((content, Outstanding { ct_hash: hash(&ct), secret, first_at, sent_at: now, ct }))
    }

    /// A challenge went out on the session with `base`.
    pub(super) fn spq_record_challenge(&mut self, peer: &DeviceAddress, base: &[u8], out: Outstanding) {
        let Ok(name) = peer.name() else { return };
        if let Some(rec) = self.spq_rec_mut(&name, base) {
            rec.challenge = Some(out);
        }
    }

    /// Send a challenge on the session with `peer` it is about. That may be an archived one: the
    /// loser when both sides started a session at once, or one retired by a send since.
    async fn spq_challenge(&mut self, peer: &DeviceAddress, base: &[u8]) {
        let Some((content, out)) = self.spq_challenge_content(peer, base) else { return };
        if let Ok(name) = peer.name() {
            self.spq.tried.insert((name, hash(base)), now_ms() as i64);
        }
        self.spq.control_on = Some((peer.clone(), base.to_vec()));
        let sent = self.send_content(std::slice::from_ref(peer), &content).await;
        self.spq.control_on = None;
        if sent.is_ok() {
            self.spq_record_challenge(peer, base, out);
        }
    }

    /// The transcript of a session from this device's point of view.
    #[allow(clippy::too_many_arguments)]
    fn spq_transcript<'a>(
        rec: &'a SessionRec,
        own_name: &'a str,
        peer_name: &'a str,
        own_ik: &'a [u8],
        peer_ik: &'a [u8],
        own_id: &'a [u8; 32],
        peer_id: &'a [u8; 32],
        ct: &'a [u8],
        kyber: &'a [u8],
    ) -> SessionTranscript<'a> {
        let we_initiated = match rec.role {
            Role::Initiator => true,
            Role::Responder => false,
            Role::Legacy => own_name < peer_name,
        };
        let (ia, ra, iik, rik, iid, rid) = if we_initiated { (own_name, peer_name, own_ik, peer_ik, own_id, peer_id) } else { (peer_name, own_name, peer_ik, own_ik, peer_id, own_id) };
        SessionTranscript {
            alice_base_key: &rec.base_key,
            initiator_addr: ia,
            responder_addr: ra,
            initiator_ec_ik: iik,
            responder_ec_ik: rik,
            initiator_pq_id: iid,
            responder_pq_id: rid,
            ciphertext: ct,
            responder_kyber_prekey: kyber,
        }
    }

    /// `Content::PqChallenge` from `sender`, which arrived on the session with `arrived_on`.
    pub(super) async fn on_pq_challenge(&mut self, sender: &DeviceAddress, arrived_on: Option<&[u8]>, base_key_hash: [u8; 32], ct: Vec<u8>, challenger_pq_id: [u8; 32], legacy: bool) {
        let Some(content) = self.spq_proof_for(sender, arrived_on, base_key_hash, &ct, challenger_pq_id, legacy) else { return };
        self.spq.control_on = arrived_on.map(|b| (sender.clone(), b.to_vec()));
        let _ = self.send_content(std::slice::from_ref(sender), &content).await;
        self.spq.control_on = None;
    }

    /// The answer to a challenge (`on_pq_challenge`), if this device gives one.
    /// `legacy`: the challenger holds the session as one from before its build (and so asks
    /// for the legacy form).
    pub(super) fn spq_proof_for(&self, sender: &DeviceAddress, arrived_on: Option<&[u8]>, base_key_hash: [u8; 32], ct: &[u8], challenger_pq_id: [u8; 32], legacy: bool) -> Option<Content> {
        if self.spq.off || self.spq.raw.is_some() {
            return None;
        }
        // Only for the session it arrived on (a challenge relayed from another session names
        // a base key this one does not have).
        let base = arrived_on.filter(|b| hash(b) == base_key_hash)?;
        let (Ok(peer_name), Ok(local)) = (sender.name(), self.local()) else { return None };
        let own_name = local.name().ok()?;
        // Only a session this device recorded: a session the peer opened with the challenge
        // itself has no record yet, and is not answered (see `SessionRec::legacy_ok`).
        let rec = self.spq_rec(&peer_name, base)?.clone();
        let use_legacy = rec.role == Role::Legacy || legacy;
        if use_legacy && !rec.legacy_ok() {
            return None;
        }
        let peer_ik = self.pinned_identity(sender)?;
        let secret = PqSecret::from_seed(self.pq.id.seed?);
        let mut ss = secret.decapsulate(ct)?;
        let own = secret.public();
        let own_ik = self.store.identity_key();
        let kyber: &[u8] = &rec.kyber_hash;
        let own_id = own.id();
        let form = if use_legacy { SessionRec::legacy(rec.base_key.clone(), rec.standing) } else { rec.clone() };
        let t = Self::spq_transcript(&form, &own_name, &peer_name, &own_ik, &peer_ik, &own_id, &challenger_pq_id, ct, if use_legacy { &[] } else { kyber });
        let tag = SessionChallenge::proof(&ss, &t);
        ss.zeroize();
        // Sent on the session it is for (`control_on`), current or not: the challenger acts on
        // a proof only when it arrives on the session it names.
        if !self.store.keeps_session(sender, base) {
            return None;
        }
        Some(Content::PqProof { base_key_hash, tag })
    }

    /// `Content::PqProof` from `sender`, which arrived on the session with `arrived_on`. Taken
    /// only on the session it names: a proof cannot confirm, or fail, any other session.
    pub(super) async fn on_pq_proof(&mut self, local: &DeviceAddress, sender: &DeviceAddress, arrived_on: Option<&[u8]>, base_key_hash: [u8; 32], tag: Vec<u8>) {
        if self.spq.off || self.spq.raw.is_some() {
            return;
        }
        if arrived_on.is_none_or(|b| hash(b) != base_key_hash) {
            return;
        }
        let (Ok(peer_name), Ok(own_name)) = (sender.name(), local.name()) else { return };
        let Some(anchor) = self.spq_anchor_of(sender) else { return };
        let Some(peer_ik) = self.pinned_identity(sender) else { return };
        let Some(own) = self.pq.id.seed.map(|s| PqSecret::from_seed(s).public()) else { return };
        let own_ik = self.store.identity_key();
        let Some(rec) = self.spq_rec_by_hash(&peer_name, &base_key_hash).cloned() else { return };
        let Some(out) = rec.challenge.as_ref() else { return };
        let kyber: &[u8] = &rec.kyber_hash;
        let (own_id, peer_id) = (own.id(), anchor.id());
        let ok = {
            let t = Self::spq_transcript(&rec, &own_name, &peer_name, &own_ik, &peer_ik, &own_id, &peer_id, &out.ct, if rec.role == Role::Legacy { &[] } else { kyber });
            // The peer answers in the legacy form for a session that predates its build: taken
            // only where this side may use it too (`SessionRec::legacy_ok`).
            let legacy = SessionRec::legacy(rec.base_key.clone(), rec.standing);
            let tl = Self::spq_transcript(&legacy, &own_name, &peer_name, &own_ik, &peer_ik, &own_id, &peer_id, &out.ct, &[]);
            (rec.role != Role::Legacy && SessionChallenge::verify(&out.secret, &t, &tag)) || (rec.legacy_ok() && SessionChallenge::verify(&out.secret, &tl, &tag))
        };
        if ok {
            if let Some(r) = self.spq_rec_by_hash(&peer_name, &base_key_hash) {
                r.standing = Standing::Proven;
                r.challenge = None;
            }
            self.spq.p.full_told.retain(|n| *n != sender.user_id);
            if rec.replaced {
                self.forget_holder(sender);
            }
            self.spq_release(local, sender, base_key_hash).await;
        } else {
            self.spq_fail(sender, base_key_hash);
        }
    }

    /// The session failed its proof (or never gave one): what was held from it goes, it is
    /// retired if current, and the user is told.
    fn spq_fail(&mut self, peer: &DeviceAddress, base_key_hash: [u8; 32]) {
        if self.spq_fail_quietly(peer, base_key_hash) {
            self.spq_notice("session_unconfirmed", peer);
        }
    }

    /// [`Self::spq_fail`] without the notice. Whether a session was failed.
    fn spq_fail_quietly(&mut self, peer: &DeviceAddress, base_key_hash: [u8; 32]) -> bool {
        // What is held from it goes even without a record.
        self.spq.p.held.retain(|h| !(h.peer == *peer && h.base_key_hash == base_key_hash));
        let Ok(name) = peer.name() else { return false };
        let Some(r) = self.spq_rec_by_hash(&name, &base_key_hash) else { return false };
        r.standing = Standing::Failed;
        r.challenge = None;
        let base = r.base_key.clone();
        if self.store.session_base_key(peer).as_deref() == Some(base.as_slice()) {
            let _ = self.store.archive_session(peer);
        }
        true
    }

    /// Deliver what was held from a session now proven, in the order it arrived.
    async fn spq_release(&mut self, local: &DeviceAddress, peer: &DeviceAddress, base_key_hash: [u8; 32]) {
        let (release, keep): (Vec<Held>, Vec<Held>) = std::mem::take(&mut self.spq.p.held).into_iter().partition(|h| h.peer == *peer && h.base_key_hash == base_key_hash);
        self.spq.p.held = keep;
        for h in release {
            Box::pin(self.handle_content(local, h.peer, &h.plaintext, h.received_at)).await;
        }
    }

    // ---- sending ----

    /// Whether the peer is unconfirmed on this session for SENDING: nothing but a challenge or
    /// a proof goes out on it.
    fn spq_unconfirmed_for_send(&self, peer: &DeviceAddress, rec: Option<&SessionRec>) -> bool {
        let anchored = self.spq_anchor_of(peer).is_some();
        match rec {
            Some(rec) => match rec.standing {
                Standing::Proven => false,
                // Set up before the peer had a PQ key here: fine until it has one.
                Standing::Classical => anchored,
                Standing::Grandfathered { since } => anchored && self.spq_grace_over(since),
                Standing::Pending | Standing::Failed => true,
            },
            // Unrecorded (only with an unreadable section, or before this build first ran).
            None => self.spq.raw.is_some() && (anchored || self.pinned_identity(peer).is_some_and(|ik| self.pq_unverifiable(&ik))),
        }
    }

    /// Before sealing anything but a challenge or a proof ([`Self::spq_control_for`]) for `peer`: a current session on
    /// which the peer is unconfirmed is retired, so the send sets up a fresh one from the peer's
    /// bundle, co-signed under its anchored key (and so proven at once).
    pub(super) fn spq_before_send(&mut self, peer: &DeviceAddress) {
        if self.spq.off {
            return;
        }
        let (Ok(name), Some(base)) = (peer.name(), self.store.session_base_key(peer)) else { return };
        if self.spq_unconfirmed_for_send(peer, self.spq_rec(&name, &base)) {
            let _ = self.store.archive_session(peer);
        }
    }

    /// After the session for a send is set up: content goes out only on a session the peer is
    /// confirmed on (or one that needs no confirming). Refused with [`SESSION_UNCONFIRMED`] while
    /// it waits for a proof (a queued send waits for it, `skwod-core`'s outbox); a session that
    /// failed its proof is never sent on (`SESSION_FAILED`).
    pub(super) fn spq_may_send(&self, peer: &DeviceAddress) -> Result<(), super::EngineError> {
        if self.spq.off {
            return Ok(());
        }
        let (Ok(name), Some(base)) = (peer.name(), self.store.session_base_key(peer)) else { return Ok(()) };
        let rec = self.spq_rec(&name, &base);
        if self.spq_unconfirmed_for_send(peer, rec) {
            if rec.is_some_and(|r| r.standing == Standing::Failed) {
                return Err(super::EngineError::Protocol(SESSION_FAILED));
            }
            return Err(super::EngineError::Protocol(SESSION_UNCONFIRMED));
        }
        Ok(())
    }

    /// Is a send to `user_id` waiting for one of its devices to confirm its current session
    /// (and not refused for good)? What a queued send waiting on [`SESSION_UNCONFIRMED`] checks.
    pub fn session_confirming_with(&self, user_id: &str) -> bool {
        if self.spq.off {
            return false;
        }
        self.spq.p.sessions.keys().filter_map(|n| DeviceAddress::parse(n)).filter(|a| a.user_id == user_id).any(|peer| {
            let Some(base) = self.store.session_base_key(&peer) else { return false };
            let rec = peer.name().ok().and_then(|n| self.spq_rec(&n, &base));
            self.spq_unconfirmed_for_send(&peer, rec) && !rec.is_some_and(|r| r.standing == Standing::Failed)
        }) || (self.spq.raw.is_some() && self.store.session_base_keys().iter().any(|(a, _)| a.user_id == user_id))
    }

    // ---- maintenance ----

    /// Send unanswered challenges again, give up on old ones, drop expired holds, and challenge
    /// sessions this device set up on a bundle that was not co-signed.
    pub(super) async fn spq_maintain(&mut self) {
        if self.spq.off || self.spq.raw.is_some() {
            return;
        }
        let now = now_ms() as i64;
        let mut resend: Vec<(DeviceAddress, Vec<u8>, i64)> = Vec::new();
        let mut fail: Vec<(DeviceAddress, [u8; 32])> = Vec::new();
        let mut tell: Vec<DeviceAddress> = Vec::new();
        for (name, recs) in &mut self.spq.p.sessions {
            let Some(peer) = DeviceAddress::parse(name) else { continue };
            for r in recs.iter_mut() {
                let due = match (&r.standing, &r.challenge) {
                    // Opportunistic: sent again, never given up on (nothing is held).
                    (Standing::Classical, Some(o)) => now - o.sent_at > RESEND_MS,
                    (Standing::Pending, _) if now - r.at > PENDING_FAIL_MS => {
                        fail.push((peer.clone(), hash(&r.base_key)));
                        false
                    }
                    (Standing::Pending | Standing::Grandfathered { .. }, Some(o)) => {
                        {
                            if now - o.first_at > UNANSWERED_MS && !r.told && matches!(r.standing, Standing::Pending) {
                                r.told = true;
                                tell.push(peer.clone());
                            }
                            now - o.sent_at > RESEND_MS
                        }
                    }
                    // Set up by us on a bundle that was not co-signed (confirm the responder), or
                    // the peer's, whose challenge could not be sent when its message came.
                    (Standing::Pending, None) => true,
                    _ => false,
                };
                if due {
                    resend.push((peer.clone(), r.base_key.clone(), r.challenge.as_ref().map_or(r.at, |o| o.sent_at)));
                }
            }
        }
        for p in tell {
            self.spq_notice("session_unconfirmed", &p);
        }
        for (p, h) in fail {
            self.spq_fail(&p, h);
        }
        // Content held past the deadline goes (its session, never proven, with it).
        let expired: Vec<(DeviceAddress, [u8; 32])> = self.spq.p.held.iter().filter(|h| now - h.received_at > PENDING_FAIL_MS).map(|h| (h.peer.clone(), h.base_key_hash)).collect();
        for (p, h) in expired {
            self.spq_fail(&p, h);
        }
        self.spq.tried.retain(|_, t| now - *t < RETRY_MS);
        resend.retain(|(peer, base, _)| {
            // Waiting after a failed try; or set up by us, retired since and holding nothing: the
            // peer may never have seen it, and nothing depends on confirming it.
            let Ok(name) = peer.name() else { return false };
            let ours = self.spq_rec(&name, base).is_some_and(|r| r.role == Role::Initiator);
            let retired = self.store.session_base_key(peer).as_deref() != Some(base.as_slice());
            let holds = self.spq.p.held.iter().any(|h| h.peer == *peer && h.base_key_hash == hash(base));
            let waiting = self.spq.tried.contains_key(&(name, hash(base)));
            let moot = ours && retired && !holds;
            !waiting && !moot
        });
        resend.sort_by_key(|(_, _, waiting_since)| *waiting_since);
        for (peer, base, _) in resend.into_iter().take(MAX_CHALLENGES_PER_PASS) {
            // (Nothing is sent for a session no longer kept.)
            self.spq_challenge(&peer, &base).await;
        }
    }

    // ---- state ----

    pub(super) fn spq_unreadable(&self) -> bool {
        self.spq.raw.is_some()
    }

    pub(super) fn spq_reset_unreadable(&mut self) {
        if self.spq.raw.take().is_some() {
            self.spq.p = SessionPqPersist::default();
            // Nothing is grandfathered after a repair: every session with an anchored peer is
            // challenged.
            self.spq.p.initialized = true;
            self.spq.p.grandfathered_by = core_version().to_string();
        }
    }

    /// Behave as a build without session proofs (interop tests).
    #[doc(hidden)]
    pub fn set_session_proofs_off_for_test(&mut self, off: bool) {
        self.spq.off = off;
    }

    /// How many messages are held for unproven sessions (tests, diagnostics).
    pub fn held_for_session_proof(&self) -> usize {
        self.spq.p.held.len()
    }

    /// Whether a session with `peer` is proven (tests, diagnostics): the current one.
    pub fn session_proven(&self, peer: &DeviceAddress) -> Option<bool> {
        let (Ok(name), Some(base)) = (peer.name(), self.store.session_base_key(peer)) else { return None };
        self.spq_rec(&name, &base).map(|r| r.standing == Standing::Proven)
    }
}
