//! 0.54: how often this device may ask the server for a contact's prekey bundle.
//!
//! The server counts bundle fetches per (caller ACCOUNT, target account) in a fixed window
//! (`e2ee_bundle_target:{caller}:{target}`, 15 a minute and 60 an hour), and a refused fetch
//! counts too. Every device of the account draws on the same allowance. So a device that keeps
//! asking for a bundle it is refused keeps the window shut for itself and for its siblings, and
//! messages to that contact stall on all of them. Three things here stop that:
//!
//! - **One hold per target.** After a 429 for a contact, no bundle for any of their devices is
//!   asked for until the hold ends: not by the outbox, the owed deliveries, a session repair or
//!   anything else, since every one of them goes through `ensure_session`. The hold starts at
//!   the server's window, grows on each further 429, and takes a `Retry-After` when there is one (up to the hour cap,
//!   `BUNDLE_HOLD_MAX_MS`: every hold is clamped to its cap from now, on load and on each check).
//! - **Owed deliveries remember how they last failed.** A forced pass (`retry_deliveries(true)`,
//!   which the apps call on every sealed event, push wake and timer) only skips the backoff of a
//!   delivery that was never tried or whose last failure was the network. One that was refused
//!   (a 429, another 4xx, a held key) waits for its backoff.
//! - **Session repairs back off per device**, growing with each repair that did not help, and are
//!   never made for a device this one does not send to (held, blocked, not vouched for).
//!
//! The state is persisted (iOS reloads it on every return to the front, which used to reset the
//! repair throttle). It is not in the key backup: a restored install starts with no holds.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use skwod_crypto::DeviceAddress;

use super::{Engine, EngineError};
use crate::client::ClientError;

/// Engine-state section holding [`PacingState`] (0.54). Skipped by a build that does not know it.
pub(super) const SECTION_PACING: u8 = 0xA5;

/// The first hold after a 429 on a contact's bundles: the server's window is a fixed minute,
/// so anything shorter only earns another refusal that counts.
pub(super) const BUNDLE_HOLD_MIN_MS: i64 = 60_000;
/// The longest hold our own backoff reaches (the server's longer window is an hour).
pub(super) const BUNDLE_HOLD_MAX_MS: i64 = 60 * 60_000;
/// The least time between two repairs of the session with one device (what it always was)…
pub(super) const REPAIR_MIN_MS: i64 = 10 * 60_000;
/// …doubling with each repair that did not help, up to this.
pub(super) const REPAIR_MAX_MS: i64 = 12 * 60 * 60_000;
/// Bounds on what is remembered (oldest / soonest-expiring go first).
const MAX_HOLDS: usize = 1024;
const MAX_REPAIRS: usize = 1024;
const MAX_FAILS: usize = 4096;

/// The body of the 429 this device answers itself while a hold is on (same words as the server's).
pub(super) const HELD_BODY: &str = r#"{"error":"rate limited"}"#;

/// How a delivery attempt last failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum FailKind {
    /// The network or the host was not there. Retrying costs the target's allowance nothing.
    Transport,
    /// 429 (or 425): the server is counting. Never retried before its backoff.
    RateLimited,
    /// Any other 4xx.
    Refused,
    /// The device may not be sent to as it stands (a key change on hold, a blocked key).
    Held,
    /// Anything else (crypto, protocol): retried on its backoff.
    Other,
}

impl FailKind {
    pub(super) fn of(e: &EngineError) -> Self {
        match e {
            EngineError::Client(ClientError::Transport(_) | ClientError::NotSent { .. } | ClientError::NoAnswer(_) | ClientError::StaleCredential) => FailKind::Transport,
            EngineError::Client(ClientError::Status { status: 502..=504, .. }) => FailKind::Transport,
            EngineError::Client(ClientError::Status { status: 425 | 429, .. }) => FailKind::RateLimited,
            EngineError::Client(ClientError::Status { status: 400..=499, .. }) => FailKind::Refused,
            EngineError::IdentityChanged(_) => FailKind::Held,
            _ => FailKind::Other,
        }
    }
}

/// "Not before `until_ms`", after `strikes` in a row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Backoff {
    pub strikes: u32,
    pub until_ms: i64,
}

impl Backoff {
    pub fn active(&self, now: i64) -> bool {
        now < self.until_ms
    }

    /// One more strike at `now`: wait `min` doubled per earlier strike — or what the server
    /// asked for, if that is longer — never more than `max`.
    pub fn strike(&mut self, now: i64, min: i64, max: i64, retry_after_s: Option<u64>) {
        self.strikes = self.strikes.saturating_add(1);
        let grown = min.saturating_mul(1i64 << (self.strikes - 1).min(20)).min(max);
        let asked = retry_after_s.map_or(0, |s| (s.min(crate::client::MAX_RETRY_AFTER_S) as i64).saturating_mul(1000));
        self.until_ms = now.saturating_add(grown.max(asked).min(max));
    }

    /// No later than `max` from `now` (review 0.54 L3): a hold set while the clock was ahead
    /// (or read from a state written then) must not outlast its longest wait once it is back.
    pub fn clamped(mut self, now: i64, max: i64) -> Self {
        self.until_ms = self.until_ms.min(now.saturating_add(max));
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct PacingState {
    /// Target user id → no bundle for any of their devices before the hold ends.
    pub bundle_holds: BTreeMap<String, Backoff>,
    /// [`delivery_key`] of an owed delivery → how its last attempt failed.
    pub delivery_fail: BTreeMap<String, FailKind>,
    /// Device name → its last repair, and how many in a row did not help.
    pub repairs: BTreeMap<String, Backoff>,
}

impl PacingState {
    pub(super) fn import(body: Option<&[u8]>) -> Self {
        let mut s: PacingState = body.and_then(|b| postcard::from_bytes(b).ok()).unwrap_or_default();
        s.clamp(super::now_ms() as i64);
        s.bound();
        s
    }

    /// Every hold and repair backoff no later than its longest wait from `now`.
    pub(super) fn clamp(&mut self, now: i64) {
        for b in self.bundle_holds.values_mut() {
            *b = b.clamped(now, BUNDLE_HOLD_MAX_MS);
        }
        for b in self.repairs.values_mut() {
            *b = b.clamped(now, REPAIR_MAX_MS);
        }
    }

    pub(super) fn bound(&mut self) {
        fn trim(map: &mut BTreeMap<String, Backoff>, max: usize) {
            while map.len() > max {
                let Some(k) = map.iter().min_by_key(|(_, b)| b.until_ms).map(|(k, _)| k.clone()) else { break };
                map.remove(&k);
            }
        }
        trim(&mut self.bundle_holds, MAX_HOLDS);
        trim(&mut self.repairs, MAX_REPAIRS);
        while self.delivery_fail.len() > MAX_FAILS {
            let Some(k) = self.delivery_fail.keys().next().cloned() else { break };
            self.delivery_fail.remove(&k);
        }
    }

    /// The hold on `user`'s bundles, if it is on at `now`.
    /// (Clamped where it is kept, review 0.54 L3: a hold set while the clock was ahead ends no
    /// later than its longest wait from the first check after the clock is back.)
    pub(super) fn bundle_hold(&mut self, user: &str, now: i64) -> Option<Backoff> {
        let h = self.bundle_holds.get_mut(user)?;
        *h = h.clamped(now, BUNDLE_HOLD_MAX_MS);
        Some(*h).filter(|h| h.active(now))
    }

    /// Is a repair of the session with device `name` still backed off at `now`? (Clamped where
    /// it is kept, as [`Self::bundle_hold`].)
    pub(super) fn repair_held(&mut self, name: &str, now: i64) -> bool {
        self.repairs.get_mut(name).is_some_and(|b| {
            *b = b.clamped(now, REPAIR_MAX_MS);
            b.active(now)
        })
    }

    /// The server refused a bundle of `user`'s with a 429.
    pub(super) fn hold_bundles(&mut self, user: &str, now: i64, retry_after_s: Option<u64>) {
        self.bundle_holds.entry(user.to_string()).or_default().strike(now, BUNDLE_HOLD_MIN_MS, BUNDLE_HOLD_MAX_MS, retry_after_s);
        self.bound();
    }
}

/// Key of an owed delivery in [`PacingState::delivery_fail`].
pub(super) fn delivery_key(message_id: &str, device: &DeviceAddress) -> String {
    format!("{message_id}|{}|{}", device.user_id, device.device_id)
}

impl Engine {
    pub(super) fn pacing_export(&self) -> Vec<u8> {
        postcard::to_stdvec(&self.pacing).expect("engine state serialization is infallible")
    }

    /// Is the session with `peer` one this device would repair at all? Only with a device it
    /// sends to: a verified sibling, or a contact's vouched-for live device whose key is neither
    /// held nor blocked, of a contact whose sends are not on hold.
    pub(super) fn repairable(&self, peer: &DeviceAddress) -> bool {
        if self.user_id.as_deref() == Some(peer.user_id.as_str()) {
            return self.siblings.contains_key(&peer.device_id);
        }
        if self.contact_blocked(&peer.user_id) || !self.contact_device_trusted(peer) {
            return false;
        }
        if self.held_devices(&peer.user_id).iter().any(|(d, _)| d == &peer.device_id) {
            return false;
        }
        !self.contact_identity(peer).is_some_and(|k| self.key_rejected(&peer.user_id, k))
    }
}
