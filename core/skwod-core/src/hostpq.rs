//! The server's post-quantum instance key, as an app sees it (docs/SECURITY.md, "Post-quantum
//! server identity").
//!
//! - **The host proof** ([`PinnedHostCheck`]): every p2p connection to a host must pass it before
//!   it carries a request. The host signs a fresh nonce and the connection's TLS exporter with
//!   its post-quantum instance key, so the proof verifies only on the connection it was made on.
//!   With a key pinned for the host, a connection without a valid proof by THAT key is closed
//!   before anything (a session token included) is sent. Without a pin, a missing proof is
//!   allowed (an older server: the app says "server not post-quantum") but a proof that does not
//!   verify is not.
//! - **The pin** ([`host_pq_pin_offer`]): what the app keeps per host, in a versioned record
//!   (`skwod-hostpq:1:<source>:<key id>`). Sources, strongest first: an invite's `q=` or a v2
//!   pairing code (typed or scanned, so not the network's word), the skwod owner's
//!   endorsement, the first proof seen (TOFU). A stored pin is never replaced by a different
//!   key, whatever the source: that is a conflict, and the app blocks the host until the person
//!   decides. A record that does not read back is a conflict too, never "no pin".

use std::sync::{Arc, Mutex};

use skwod_crypto::instance::{self, HostBinding};
use skwod_net::{HostProofCheck, HostProofVerdict};

use crate::{CoreError, SkwodClient};

/// What a host's post-quantum proof showed on the latest connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HostPqStatus {
    /// No connection has been checked yet.
    Unchecked,
    /// The host proved its post-quantum key on this connection.
    PostQuantum,
    /// The host offered no proof (a server that predates it) and no key is pinned: the app shows
    /// "server not post-quantum".
    Classical,
}

/// [`P2pSession::host_pq`](crate::P2pSession::host_pq): the latest connection's status and the key
/// that proved it (its id, as invites and pairing codes spell it).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HostPqState {
    pub status: HostPqStatus,
    pub key_id: Option<String>,
}

/// The member side of the host proof for one host. Shared by every connection of a session
/// (re-dials and the anonymous throwaway connections included), so its state is the latest.
///
/// The pin LATCHES: it starts as the app's stored (or pending) pin, and the first key the host
/// proves becomes the pin for the rest of the session. Every later connection must prove that
/// same key; a different key, or no proof at all, is refused (`HostKeyChanged`), so a re-dial
/// can never quietly fall back to another key or to no proof.
pub(crate) struct PinnedHostCheck {
    inner: Mutex<Latch>,
}

struct Latch {
    pin: Option<[u8; 32]>,
    state: HostPqState,
}

impl PinnedHostCheck {
    pub(crate) fn new(pin: Option<[u8; 32]>) -> Arc<Self> {
        Arc::new(Self { inner: Mutex::new(Latch { pin, state: HostPqState { status: HostPqStatus::Unchecked, key_id: None } }) })
    }

    pub(crate) fn state(&self) -> HostPqState {
        self.lock().state.clone()
    }

    /// The key every connection of this session must prove (the app's pin, or the first proven).
    #[cfg(test)]
    pub(crate) fn pin(&self) -> Option<[u8; 32]> {
        self.lock().pin
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Latch> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl HostProofCheck for PinnedHostCheck {
    fn check(&self, nonce: &[u8; 32], exporter: &[u8; 32], host_node_id: &[u8; 32], answer: Option<&[u8]>) -> HostProofVerdict {
        // One lock for the decision and the latch: two connections checked at once cannot both
        // pin (different) keys.
        let mut latch = self.lock();
        let Some(answer) = answer else {
            // An older server says nothing. Fine while no key is pinned; never once one is
            // (stored, pending, or proven earlier in this session).
            if latch.pin.is_some() {
                return HostProofVerdict::Refused;
            }
            latch.state = HostPqState { status: HostPqStatus::Classical, key_id: None };
            return HostProofVerdict::NotOffered;
        };
        let msg = instance::pq_host_message(nonce, HostBinding::TlsExporter { exporter, node_id: host_node_id });
        match instance::pq_check_host_answer(answer, &msg, latch.pin.as_ref()) {
            Some(key) => {
                let id = key.id();
                latch.pin = Some(id);
                latch.state = HostPqState { status: HostPqStatus::PostQuantum, key_id: Some(instance::pq_id_b32(&id)) };
                HostProofVerdict::Proven
            }
            // A proof that does not verify (another connection's, another key's, garbled) is
            // refused even without a pin: an honest server either proves or says nothing.
            None => HostProofVerdict::Refused,
        }
    }
}

/// A pinned key id from the app (base32 as in invites, or hex). An unreadable one is an error,
/// never "no pin".
pub(crate) fn parse_pin(pin: Option<&str>) -> Result<Option<[u8; 32]>, CoreError> {
    match pin {
        None => Ok(None),
        Some(s) => instance::parse_pq_id(s.trim()).map(Some).ok_or_else(|| CoreError::Invalid { detail: "malformed post-quantum key id".into() }),
    }
}

/// Where a pinned host key came from, strongest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, uniffi::Enum)]
pub enum HostPqSource {
    /// The first proof the host gave (trust on first use).
    Tofu,
    /// The skwod owner's device vouched for it.
    Owner,
    /// A v2 pairing code from another of the person's devices.
    Pairing,
    /// The `q=` of an invite.
    Invite,
}

impl HostPqSource {
    fn as_str(self) -> &'static str {
        match self {
            HostPqSource::Tofu => "tofu",
            HostPqSource::Owner => "owner",
            HostPqSource::Pairing => "pairing",
            HostPqSource::Invite => "invite",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "tofu" => HostPqSource::Tofu,
            "owner" => HostPqSource::Owner,
            "pairing" => HostPqSource::Pairing,
            "invite" => HostPqSource::Invite,
            _ => return None,
        })
    }
}

const PIN_PREFIX: &str = "skwod-hostpq:1:";

/// A stored host pin, read back.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HostPqPin {
    /// The key id, base32 (52 characters).
    pub key_id: String,
    pub source: HostPqSource,
}

fn encode_pin(id: &[u8; 32], source: HostPqSource) -> String {
    format!("{PIN_PREFIX}{}:{}", source.as_str(), instance::pq_id_b32(id))
}

fn decode_pin(stored: &str) -> Option<([u8; 32], HostPqSource)> {
    let rest = stored.strip_prefix(PIN_PREFIX)?;
    let (source, id) = rest.split_once(':')?;
    let id = instance::parse_pq_id(id).filter(|_| id.len() == 52)?;
    Some((id, HostPqSource::parse(source)?))
}

/// Read a stored pin. An unreadable record is an error: the app must treat the host as
/// blocked, never as unpinned.
#[uniffi::export]
pub fn host_pq_pin_read(stored: String) -> Result<HostPqPin, CoreError> {
    let (id, source) = decode_pin(&stored).ok_or_else(|| CoreError::Invalid { detail: "unreadable post-quantum host pin".into() })?;
    Ok(HostPqPin { key_id: instance::pq_id_b32(&id), source })
}

/// What to do with an offered key for a host ([`host_pq_pin_offer`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum HostPqPinDecision {
    /// Nothing changes.
    Keep,
    /// Store this record (a first pin, or the same key from a stronger source).
    Store { record: String },
    /// A different key than the pinned one, or a stored record that does not read: block the
    /// host and tell the person. Nothing is replaced.
    Conflict,
}

/// Merge an offered key (`key_id`, from `source`) into the stored pin for a host. Never
/// replaces a pinned key with another; a weaker source never changes the record.
#[uniffi::export]
pub fn host_pq_pin_offer(stored: Option<String>, key_id: String, source: HostPqSource) -> Result<HostPqPinDecision, CoreError> {
    let offered = instance::parse_pq_id(key_id.trim()).ok_or_else(|| CoreError::Invalid { detail: "malformed post-quantum key id".into() })?;
    let Some(stored) = stored else {
        return Ok(HostPqPinDecision::Store { record: encode_pin(&offered, source) });
    };
    let Some((pinned, pinned_source)) = decode_pin(&stored) else { return Ok(HostPqPinDecision::Conflict) };
    if pinned != offered {
        return Ok(HostPqPinDecision::Conflict);
    }
    Ok(if source > pinned_source { HostPqPinDecision::Store { record: encode_pin(&offered, source) } } else { HostPqPinDecision::Keep })
}

/// The key id to dial a host with, from its stored pin record: `None` when there is no record,
/// an error when there is one that does not read (the host stays blocked).
#[uniffi::export]
pub fn host_pq_pin_for_dial(stored: Option<String>) -> Result<Option<String>, CoreError> {
    match stored {
        None => Ok(None),
        Some(s) => host_pq_pin_read(s).map(|p| Some(p.key_id)),
    }
}


// ---- https: the post-quantum half of the origin-bound checks ----
//
// Over https the proof is bound to the ORIGIN only: TLS ends at whatever fronts the server (a
// reverse proxy), so no TLS exporter is shared with it. It proves that the holder of the pinned
// post-quantum key vouches for that address (a moved address, an address record, a beacon
// result), not that this TLS connection reaches it. Only the p2p host proof is channel-bound.

fn b64(v: &serde_json::Value, k: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    v[k].as_str().and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
}

/// The PQ instance key id of an `/api/instance/identity` answer: `None` when it has none (an
/// older server); an error when it has one that does not decode or does not match its id.
pub(crate) fn identity_pq_id(v: &serde_json::Value) -> Result<Option<String>, CoreError> {
    let bad = || CoreError::Invalid { detail: "unexpected server response".into() };
    let (key, id) = (&v["pq_instance_key"], &v["pq_instance_id"]);
    if key.is_null() && id.is_null() {
        return Ok(None);
    }
    let key = b64(v, "pq_instance_key").and_then(|k| skwod_crypto::pq::PqPublic::decode(&k)).ok_or_else(bad)?;
    let id = id.as_str().and_then(instance::parse_pq_id).ok_or_else(bad)?;
    (key.id() == id).then(|| Some(instance::pq_id_b32(&id))).ok_or_else(bad)
}

/// The PQ instance key the server at `api` serves, if its id is `pinned`.
async fn pinned_key(api: &skwod_sync::ApiClient, pinned: &[u8; 32]) -> Result<Option<skwod_crypto::pq::PqPublic>, CoreError> {
    let v = api.get("/api/instance/identity").await?;
    let key = b64(&v, "pq_instance_key").and_then(|k| skwod_crypto::pq::PqPublic::decode(&k));
    Ok(key.filter(|k| &k.id() == pinned))
}

/// [`crate::verify_server_identity`] that also requires the post-quantum half when a PQ key id is
/// pinned (`pinned_pq_key_id`): the server must sign the nonce and the origin with THAT key. A
/// server that offers no PQ proof fails once a PQ key is pinned. With no PQ pin it is exactly
/// `verify_server_identity`.
#[uniffi::export(async_runtime = "tokio")]
pub async fn verify_server_identity_pq(base_url: String, pinned_server_public_b64: String, pinned_pq_key_id: Option<String>) -> Result<bool, CoreError> {
    use base64::Engine;
    let Some(pin) = parse_pin(pinned_pq_key_id.as_deref())? else {
        return crate::prove_identity(base_url, pinned_server_public_b64, false).await;
    };
    let pinned = base64::engine::general_purpose::STANDARD.decode(pinned_server_public_b64.as_bytes()).map_err(|_| CoreError::Invalid { detail: "unexpected server response".into() })?;
    let Some(origin) = crate::proof_origin(&base_url, false) else { return Ok(false) };
    let api = skwod_sync::ApiClient::new(base_url);
    let Some(key) = pinned_key(&api, &pin).await? else { return Ok(false) };
    let nonce: [u8; 32] = skwod_crypto::random_bytes();
    let v = match api.post("/api/instance/prove", serde_json::json!({ "nonce": base64::engine::general_purpose::STANDARD.encode(nonce), "origin": origin })).await {
        Ok(v) => v,
        Err(skwod_sync::ClientError::Status { status: 403, .. }) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    Ok(origin_proof_holds(&pinned, &key, &nonce, &origin, &v))
}

/// Both halves of an origin-bound proof: the Ed25519 one under the pinned instance key and the
/// post-quantum one under the pinned PQ key.
pub(crate) fn origin_proof_holds(pinned_ed: &[u8], key: &skwod_crypto::pq::PqPublic, nonce: &[u8], origin: &str, v: &serde_json::Value) -> bool {
    let (Some(presented), Some(sig), Some(pq_sig)) = (b64(v, "server_public"), b64(v, "signature"), b64(v, "pq_signature")) else { return false };
    let Some(msg) = instance::proof_message_v2(nonce, origin) else { return false };
    let pq_msg = instance::pq_host_message(nonce, HostBinding::Origin(origin));
    presented == pinned_ed && instance::verify(pinned_ed, &msg, &sig) && instance::pq_verify(key, pinned_ed, &pq_msg, &pq_sig)
}

/// [`crate::fetch_address_record`] that, with a PQ key id pinned, accepts a record only with a
/// valid `pq_signature` by that key (a server without one yields `None`).
#[uniffi::export(async_runtime = "tokio")]
pub async fn fetch_address_record_pq(base_url: String, pinned_server_public_b64: String, pinned_pq_key_id: Option<String>, last_ts: i64) -> Result<Option<crate::AddressRecord>, CoreError> {
    use base64::Engine;
    let Some(pin) = parse_pin(pinned_pq_key_id.as_deref())? else {
        return crate::fetch_address_record(base_url, pinned_server_public_b64, last_ts).await;
    };
    let pinned = base64::engine::general_purpose::STANDARD.decode(pinned_server_public_b64.as_bytes()).map_err(|_| CoreError::Invalid { detail: "pinned key is not base64".into() })?;
    let api = skwod_sync::ApiClient::new(base_url);
    let Some(key) = pinned_key(&api, &pin).await? else { return Ok(None) };
    let v = match api.get("/api/instance/address-record").await {
        Ok(v) => v,
        Err(skwod_sync::ClientError::Status { status: 404, .. }) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    Ok(check_address_record_pq(&pinned, &key, &v, last_ts, crate::now_ms()))
}

pub(crate) fn check_address_record_pq(pinned_ed: &[u8], key: &skwod_crypto::pq::PqPublic, v: &serde_json::Value, last_ts: i64, now: i64) -> Option<crate::AddressRecord> {
    let record = crate::check_address_record(pinned_ed, v, last_ts, now)?;
    let pq_sig = b64(v, "pq_signature")?;
    instance::pq_verify(key, pinned_ed, &instance::address_record_message(&record.address, record.ts), &pq_sig).then_some(record)
}


/// [`SkwodClient::host_pq_checks`].
#[derive(uniffi::Record, Debug, Clone, PartialEq)]
pub struct HostPqChecks {
    /// A space owner endorsed the pinned key with its own post-quantum key.
    pub owner_endorsed: bool,
    /// One of this account's own devices, or a space owner with a valid endorsement, reported a
    /// different key: the engine accepts nothing under the pin and the app blocks the host until
    /// the person keeps the pin from the confirmed block screen (`keep_pin_after_host_pq_conflict`),
    /// forgets it, or pairs again.
    pub conflict: Option<HostPqReport>,
    /// Another member's device reported a different key: a warning only
    /// (`dismiss_host_pq_warning`).
    pub warning: Option<HostPqReport>,
}

/// Who reported which other key (base32 id).
#[derive(uniffi::Record, Debug, Clone, PartialEq)]
pub struct HostPqReport {
    pub user_id: String,
    pub pq_key_id: String,
}

// ---- the address beacon ----

/// [`crate::publish_beacon_address`] that also publishes the note carrying the host's
/// post-quantum instance key id (`pq_key_id`, base32), sealed with the address. Builds that read
/// only the first note are unaffected.
#[uniffi::export(async_runtime = "tokio")]
pub async fn publish_beacon_address_pq(beacon_secret_hex: String, content_key_hex: String, address: String, pq_key_id: String, relays: Vec<String>) -> bool {
    let Some(id) = instance::parse_pq_id(&pq_key_id) else { return false };
    skwod_sync::beacon::publish_address_pq_private(&beacon_secret_hex, &content_key_hex, &address, &id, &crate::beacon_relays(relays)).await.is_ok()
}

/// Which beacon note to follow: the newest of the two. A post-quantum note naming another key
/// than the pinned one is refused outright (`Err`), whatever the other note says.
fn pick_beacon_note(pin: Option<&[u8; 32]>, plain: Option<(u64, String)>, pq: Option<(u64, String, [u8; 32])>) -> Result<Option<(u64, String)>, ()> {
    if let (Some(pin), Some((_, _, id))) = (pin, &pq) {
        if id != pin {
            return Err(());
        }
    }
    Ok(match (plain, pq) {
        (Some(a), Some((ts, address, _))) => Some(if ts >= a.0 { (ts, address) } else { a }),
        (a, Some((ts, address, _))) => a.or(Some((ts, address))),
        (a, None) => a,
    })
}

/// [`crate::resolve_beacon_verified`] with the host's post-quantum key: the newest note (either
/// kind) is followed only if the address then proves the pinned Ed25519 key AND, with a PQ key id
/// pinned (`pinned_pq_key_id`), the pinned PQ key, bound to that address. A note naming another
/// PQ key than the pinned one is refused. The key id in a note is never pinned from here.
#[uniffi::export(async_runtime = "tokio")]
pub async fn resolve_beacon_verified_pq(
    beacon_pubkey_hex: String,
    content_key_hex: String,
    pinned_server_public_b64: String,
    pinned_pq_key_id: Option<String>,
    min_created_at: u64,
    relays: Vec<String>,
) -> Option<crate::BeaconResolution> {
    let pin = parse_pin(pinned_pq_key_id.as_deref()).ok()?;
    let relays = crate::beacon_relays(relays);
    let plain = skwod_sync::beacon::resolve_address_private(&beacon_pubkey_hex, &content_key_hex, &relays, min_created_at).await;
    let pq = skwod_sync::beacon::resolve_address_pq_private(&beacon_pubkey_hex, &content_key_hex, &relays, min_created_at).await;
    let (created_at, address) = pick_beacon_note(pin.as_ref(), plain, pq).ok()??;
    match verify_server_identity_pq(address.clone(), pinned_server_public_b64, pinned_pq_key_id).await {
        Ok(true) => Some(crate::BeaconResolution { address, created_at }),
        _ => None,
    }
}

// ---- the workspace's engine ----

#[uniffi::export(async_runtime = "tokio")]
impl SkwodClient {
    /// Pin the server's post-quantum instance key for this workspace by its id (the stored pin
    /// record's `key_id`). From then on the sealed-sender root binding, owner attestations and
    /// the instance-owner record are accepted only with a valid co-signature by that key. Call
    /// it with [`crate::SkwodClient::set_pinned_server_key`], before `go_online`.
    pub async fn set_pinned_pq_instance_key(&self, key_id: String) -> Result<(), CoreError> {
        let id = parse_pin(Some(&key_id))?.expect("a pin was given");
        self.engine.lock().await.set_pinned_pq_instance(id);
        self.persist().await;
        Ok(())
    }

    /// The confirmed "forget this host's key" for this workspace: its engine drops the pin (and
    /// what it accepted under it) at once, not at the next open.
    pub async fn clear_pinned_pq_instance_key(&self) {
        self.engine.lock().await.clear_pinned_pq_instance();
        self.persist().await;
    }

    /// What this workspace's other devices and contacts said about its pinned post-quantum key
    /// ([`HostPqChecks`]).
    pub async fn host_pq_checks(&self) -> HostPqChecks {
        let (owner_endorsed, conflict, warning) = self.engine.lock().await.host_pq_checks();
        let report = |r: Option<(String, [u8; 32])>| r.map(|(user_id, id)| HostPqReport { user_id, pq_key_id: instance::pq_id_b32(&id) });
        HostPqChecks { owner_endorsed, conflict: report(conflict), warning: report(warning) }
    }

    /// The person dismisses the warning that was shown (`report`, exactly). False: the current
    /// warning is another one (show that one instead). The pin stays; the same report from the
    /// same member is not shown again. Never resolves a blocking report.
    pub async fn dismiss_host_pq_warning(&self, report: HostPqReport) -> Result<bool, CoreError> {
        let id = parse_pin(Some(&report.pq_key_id))?.expect("a key id was given");
        let done = self.engine.lock().await.dismiss_host_pq_warning(&report.user_id, id);
        self.persist().await;
        Ok(done)
    }

    /// From the confirmed block screen only: keep the pinned key after the blocking report that
    /// was shown (`report`, exactly). False: the current one differs. Nothing is suppressed: the
    /// same report sent again blocks again.
    pub async fn keep_pin_after_host_pq_conflict(&self, report: HostPqReport) -> Result<bool, CoreError> {
        let id = parse_pin(Some(&report.pq_key_id))?.expect("a key id was given");
        let done = self.engine.lock().await.keep_pin_after_host_pq_conflict(&report.user_id, id);
        self.persist().await;
        Ok(done)
    }

    /// The post-quantum instance key id this workspace pinned (base32), if any.
    pub async fn pinned_pq_instance_key(&self) -> Option<String> {
        self.engine.lock().await.pinned_pq_instance().map(|id| instance::pq_id_b32(&id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skwod_crypto::pq::PqSecret;

    #[test]
    fn a_beacon_note_naming_another_pq_key_is_refused_and_the_newest_note_is_followed() {
        let (pin, other) = ([1u8; 32], [2u8; 32]);
        let plain = |ts: u64| Some((ts, "https://plain".to_string()));
        let pq = |ts: u64, id: [u8; 32]| Some((ts, "https://pq".to_string(), id));
        assert_eq!(pick_beacon_note(Some(&pin), plain(5), pq(9, other)), Err(()), "another key: refused, not the other note");
        assert_eq!(pick_beacon_note(Some(&pin), None, pq(9, other)), Err(()));
        assert_eq!(pick_beacon_note(Some(&pin), plain(5), pq(9, pin)), Ok(Some((9, "https://pq".into()))));
        assert_eq!(pick_beacon_note(Some(&pin), plain(9), pq(5, pin)), Ok(Some((9, "https://plain".into()))), "newest wins (the address still has to prove the pin)");
        assert_eq!(pick_beacon_note(Some(&pin), plain(5), None), Ok(Some((5, "https://plain".into()))));
        assert_eq!(pick_beacon_note(None, None, pq(5, other)), Ok(Some((5, "https://pq".into()))), "no pin: a hint only");
        assert_eq!(pick_beacon_note(None, None, None), Ok(None));
    }

    fn answer(secret: &PqSecret, nonce: &[u8; 32], exporter: &[u8; 32], node: &[u8; 32]) -> Vec<u8> {
        let (_, ed) = instance::generate();
        let msg = instance::pq_host_message(nonce, HostBinding::TlsExporter { exporter, node_id: node });
        instance::pq_host_answer(secret, &ed, &msg).unwrap()
    }

    #[test]
    fn the_first_proven_key_is_pinned_for_every_later_connection() {
        let (real, other) = (PqSecret::from_seed([1; 32]), PqSecret::from_seed([2; 32]));
        let (n, e, h) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let check = PinnedHostCheck::new(None);
        assert_eq!(check.check(&n, &e, &h, Some(&answer(&real, &n, &e, &h))), HostProofVerdict::Proven);
        assert_eq!(check.pin(), Some(real.public().id()), "latched");
        // A re-dial in the same session: another key, or no proof, is refused.
        assert_eq!(check.check(&n, &e, &h, Some(&answer(&other, &n, &e, &h))), HostProofVerdict::Refused);
        assert_eq!(check.check(&n, &e, &h, None), HostProofVerdict::Refused);
        // The same key still passes, and the state still names it.
        assert_eq!(check.check(&n, &e, &h, Some(&answer(&real, &n, &e, &h))), HostProofVerdict::Proven);
        assert_eq!(check.state().key_id, Some(instance::pq_id_b32(&real.public().id())));
        // A session that started classical latches as soon as the host proves a key.
        let classical = PinnedHostCheck::new(None);
        assert_eq!(classical.check(&n, &e, &h, None), HostProofVerdict::NotOffered);
        assert_eq!(classical.check(&n, &e, &h, Some(&answer(&real, &n, &e, &h))), HostProofVerdict::Proven);
        assert_eq!(classical.check(&n, &e, &h, None), HostProofVerdict::Refused);
    }

    #[test]
    fn a_pinned_host_must_prove_that_key_on_this_connection() {
        let real = PqSecret::from_seed([1; 32]);
        let other = PqSecret::from_seed([2; 32]);
        let (nonce, exporter, node) = ([3; 32], [4; 32], [5; 32]);
        let check = PinnedHostCheck::new(Some(real.public().id()));
        assert_eq!(check.state().status, HostPqStatus::Unchecked);
        assert_eq!(check.check(&nonce, &exporter, &node, Some(&answer(&real, &nonce, &exporter, &node))), HostProofVerdict::Proven);
        assert_eq!(check.state(), HostPqState { status: HostPqStatus::PostQuantum, key_id: Some(instance::pq_id_b32(&real.public().id())) });
        // Nothing offered (an older server, or a relay that drops the stream): refused.
        assert_eq!(check.check(&nonce, &exporter, &node, None), HostProofVerdict::Refused);
        // Another key: refused.
        assert_eq!(check.check(&nonce, &exporter, &node, Some(&answer(&other, &nonce, &exporter, &node))), HostProofVerdict::Refused);
        // The right key, but made on another TLS session (a relay in the middle): refused.
        assert_eq!(check.check(&nonce, &exporter, &node, Some(&answer(&real, &nonce, &[9; 32], &node))), HostProofVerdict::Refused);
        // Garbage: refused.
        assert_eq!(check.check(&nonce, &exporter, &node, Some(b"no")), HostProofVerdict::Refused);
    }

    #[test]
    fn an_unpinned_host_may_be_classical_but_never_present_a_bad_proof() {
        let real = PqSecret::from_seed([1; 32]);
        let (nonce, exporter, node) = ([3; 32], [4; 32], [5; 32]);
        let check = PinnedHostCheck::new(None);
        assert_eq!(check.check(&nonce, &exporter, &node, None), HostProofVerdict::NotOffered);
        assert_eq!(check.state().status, HostPqStatus::Classical);
        assert_eq!(check.check(&nonce, &exporter, &node, Some(&answer(&real, &nonce, &[8; 32], &node))), HostProofVerdict::Refused);
        assert_eq!(check.check(&nonce, &exporter, &node, Some(&answer(&real, &nonce, &exporter, &node))), HostProofVerdict::Proven);
        assert_eq!(check.state().key_id, Some(instance::pq_id_b32(&real.public().id())), "TOFU: the key is reported");
    }

    #[test]
    fn pins_only_grow_in_strength_and_never_change_key() {
        let a = instance::pq_id_b32(&[1; 32]);
        let b = instance::pq_id_b32(&[2; 32]);
        let HostPqPinDecision::Store { record } = host_pq_pin_offer(None, a.clone(), HostPqSource::Tofu).unwrap() else { panic!() };
        assert_eq!(host_pq_pin_read(record.clone()).unwrap(), HostPqPin { key_id: a.clone(), source: HostPqSource::Tofu });
        assert_eq!(host_pq_pin_for_dial(Some(record.clone())).unwrap(), Some(a.clone()));
        // The same key from a stronger source upgrades the record; from the same or a weaker one,
        // nothing changes.
        let HostPqPinDecision::Store { record: up } = host_pq_pin_offer(Some(record.clone()), a.clone(), HostPqSource::Invite).unwrap() else { panic!() };
        assert_eq!(host_pq_pin_read(up.clone()).unwrap().source, HostPqSource::Invite);
        assert_eq!(host_pq_pin_offer(Some(up.clone()), a.clone(), HostPqSource::Tofu).unwrap(), HostPqPinDecision::Keep);
        assert_eq!(host_pq_pin_offer(Some(up.clone()), a.clone(), HostPqSource::Invite).unwrap(), HostPqPinDecision::Keep);
        // Another key: a conflict from any source, the strongest included.
        for s in [HostPqSource::Tofu, HostPqSource::Owner, HostPqSource::Pairing, HostPqSource::Invite] {
            assert_eq!(host_pq_pin_offer(Some(record.clone()), b.clone(), s).unwrap(), HostPqPinDecision::Conflict);
            assert_eq!(host_pq_pin_offer(Some(up.clone()), b.clone(), s).unwrap(), HostPqPinDecision::Conflict);
        }
        // An unreadable record is a conflict and blocks the dial, never "no pin".
        let bads: Vec<String> = vec!["".into(), "skwod-hostpq:1:tofu".into(), format!("skwod-hostpq:2:tofu:{a}"), format!("skwod-hostpq:1:other:{a}"), format!("skwod-hostpq:1:tofu:{}", &a[..51])];
        for bad in bads {
            assert_eq!(host_pq_pin_offer(Some(bad.to_string()), a.clone(), HostPqSource::Invite).unwrap(), HostPqPinDecision::Conflict, "{bad}");
            assert!(host_pq_pin_for_dial(Some(bad.to_string())).is_err(), "{bad}");
        }
        assert_eq!(host_pq_pin_for_dial(None).unwrap(), None);
        assert!(host_pq_pin_offer(None, "nope".into(), HostPqSource::Tofu).is_err());
        assert!(parse_pin(Some("nope")).is_err());
        assert_eq!(parse_pin(None).unwrap(), None);
    }

    #[test]
    fn https_checks_need_the_pq_half_once_pinned() {
        use base64::Engine;
        let b = |x: &[u8]| base64::engine::general_purpose::STANDARD.encode(x);
        let pq = PqSecret::from_seed([1; 32]);
        let other = PqSecret::from_seed([2; 32]);
        let (sk, ed) = instance::generate();
        let nonce = [7u8; 32];
        let origin = "https://chat.example.org";
        let proof = |pq_key: &PqSecret, o: &str| serde_json::json!({
            "server_public": b(&ed),
            "signature": b(&instance::sign(&sk, &instance::proof_message_v2(&nonce, o).unwrap()).unwrap()),
            "pq_signature": b(&instance::pq_sign(pq_key, &ed, &instance::pq_host_message(&nonce, HostBinding::Origin(o)))),
        });
        assert!(origin_proof_holds(&ed, &pq.public(), &nonce, origin, &proof(&pq, origin)));
        assert!(!origin_proof_holds(&ed, &pq.public(), &nonce, origin, &proof(&other, origin)), "another PQ key");
        assert!(!origin_proof_holds(&ed, &pq.public(), &nonce, origin, &proof(&pq, "https://other.example")), "another origin");
        let mut no_pq = proof(&pq, origin);
        no_pq.as_object_mut().unwrap().remove("pq_signature");
        assert!(!origin_proof_holds(&ed, &pq.public(), &nonce, origin, &no_pq), "an older server, once a PQ key is pinned");

        let now = 10_000_000;
        let rec = |pq_key: Option<&PqSecret>| {
            let m = instance::address_record_message("https://new.example", 5000);
            let mut v = serde_json::json!({ "address": "https://new.example", "ts": 5000, "signature": b(&instance::sign(&sk, &m).unwrap()) });
            if let Some(k) = pq_key { v["pq_signature"] = serde_json::json!(b(&instance::pq_sign(k, &ed, &m))); }
            v
        };
        assert!(check_address_record_pq(&ed, &pq.public(), &rec(Some(&pq)), 0, now).is_some());
        assert!(check_address_record_pq(&ed, &pq.public(), &rec(Some(&other)), 0, now).is_none());
        assert!(check_address_record_pq(&ed, &pq.public(), &rec(None), 0, now).is_none());
        assert!(check_address_record_pq(&ed, &pq.public(), &rec(Some(&pq)), 5000, now).is_none(), "the classical rules still apply");

        // The identity answer: the key must match its id; none at all is an older server.
        let id = pq.public().id();
        assert_eq!(identity_pq_id(&serde_json::json!({})).unwrap(), None);
        assert_eq!(identity_pq_id(&serde_json::json!({ "pq_instance_key": b(pq.public().as_bytes()), "pq_instance_id": instance::pq_id_b32(&id) })).unwrap(), Some(instance::pq_id_b32(&id)));
        assert!(identity_pq_id(&serde_json::json!({ "pq_instance_key": b(pq.public().as_bytes()), "pq_instance_id": instance::pq_id_b32(&other.public().id()) })).is_err());
        assert!(identity_pq_id(&serde_json::json!({ "pq_instance_key": "AAAA", "pq_instance_id": instance::pq_id_b32(&id) })).is_err());
        assert!(identity_pq_id(&serde_json::json!({ "pq_instance_id": instance::pq_id_b32(&id) })).is_err());
    }

}

/// Host and member in one process (loopback, no discovery, no relay): the proof as it runs on
/// real QUIC connections, old and new on either side, and a proof taken from another connection.
#[cfg(test)]
mod live_tests {
    use super::*;
    use skwod_crypto::pq::PqSecret;
    use skwod_net::{BiStream, EndpointId, Host, HostBackend, LiveKitTarget, Member, NetConfig, SecretKey};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type Fut<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;

    /// How the fake host answers the proof.
    #[derive(Clone, Copy, PartialEq)]
    enum Answers {
        /// A host that predates the proof (the trait's default: nothing).
        Old,
        /// A current host with its own key.
        Real,
        /// Something in the middle: it hands out the answer the real key made for ANOTHER
        /// connection (another TLS session) to the same nonce.
        Replayed,
    }

    struct Backend {
        mode: Answers,
        key: PqSecret,
        ed: [u8; 32],
        served: Arc<AtomicUsize>,
    }

    impl HostBackend for Backend {
        fn serve_http(&self, _peer: EndpointId, _relayed: bool, mut io: BiStream) -> Fut<()> {
            let served = self.served.clone();
            Box::pin(async move {
                let mut buf = [0u8; 1024];
                let _ = io.read(&mut buf).await;
                served.fetch_add(1, Ordering::SeqCst);
                let _ = io.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
                let _ = io.shutdown().await;
            })
        }
        fn authorize_voice(&self, _bearer: String) -> Fut<bool> {
            Box::pin(async { false })
        }
        fn authorize_room(&self, _b: String, _r: String, _i: String) -> Fut<bool> {
            Box::pin(async { false })
        }
        fn livekit(&self) -> Fut<Option<LiveKitTarget>> {
            Box::pin(async { None })
        }
        fn pq_host_proof(&self, nonce: [u8; 32], exporter: [u8; 32], host: [u8; 32]) -> Fut<Option<Vec<u8>>> {
            let exporter = match self.mode {
                Answers::Old => return Box::pin(async { None }),
                Answers::Real => exporter,
                // Not this connection's exporter: the one of a different session.
                Answers::Replayed => {
                    let mut e = exporter;
                    e[0] ^= 0xff;
                    e
                }
            };
            let msg = instance::pq_host_message(&nonce, HostBinding::TlsExporter { exporter: &exporter, node_id: &host });
            let answer = instance::pq_host_answer(&self.key, &self.ed, &msg);
            Box::pin(async move { answer })
        }
    }

    fn local(mut cfg: NetConfig) -> NetConfig {
        cfg.public_fallback = false;
        cfg.discovery = skwod_net::Discovery::None;
        cfg.portmapper = false;
        cfg
    }

    async fn host(mode: Answers) -> (Host, Arc<AtomicUsize>, PqSecret) {
        let key = PqSecret::from_seed([7; 32]);
        let served = Arc::new(AtomicUsize::new(0));
        let backend = Arc::new(Backend { mode, key: key.clone(), ed: instance::generate().1, served: served.clone() });
        let host = Host::start(&local(NetConfig::host(SecretKey::generate())), backend).await.unwrap();
        (host, served, key)
    }

    /// Dial with `check` (None: a member that predates the proof) and send one request.
    async fn dial(host: &Host, check: Option<Arc<PinnedHostCheck>>) -> Result<String, skwod_net::NetError> {
        let mut cfg = local(NetConfig::member());
        cfg.host_proof = check.map(|c| skwod_net::HostProof(c as Arc<dyn skwod_net::HostProofCheck>));
        let member = Member::connect_within(&cfg, host.loopback_addr(), std::time::Duration::from_secs(8)).await?;
        let mut io = member.open_http().await?;
        io.write_all(b"GET / HTTP/1.1\r\nauthorization: Bearer secret-token\r\nconnection: close\r\n\r\n").await.unwrap();
        let mut out = String::new();
        let _ = io.read_to_string(&mut out).await;
        member.close().await;
        Ok(out)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_member_and_a_new_host_prove_the_pinned_key() {
        let (host, served, key) = host(Answers::Real).await;
        let check = PinnedHostCheck::new(Some(key.public().id()));
        assert!(dial(&host, Some(check.clone())).await.unwrap().ends_with("ok"));
        assert_eq!(check.state().status, HostPqStatus::PostQuantum);
        assert_eq!(served.load(Ordering::SeqCst), 1);
        // Unpinned: allowed, and the key is reported for trust on first use.
        let tofu = PinnedHostCheck::new(None);
        dial(&host, Some(tofu.clone())).await.unwrap();
        assert_eq!(tofu.state().key_id, Some(instance::pq_id_b32(&key.public().id())));
        // Another key pinned: refused before any request.
        let wrong = PinnedHostCheck::new(Some(PqSecret::from_seed([8; 32]).public().id()));
        assert!(matches!(dial(&host, Some(wrong)).await, Err(skwod_net::NetError::HostProof)));
        assert_eq!(served.load(Ordering::SeqCst), 2, "nothing reached the host on the refused connection");
        host.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_that_proved_a_key_refuses_another_host_on_reconnect() {
        let (first, _, key) = host(Answers::Real).await;
        let check = PinnedHostCheck::new(None);
        dial(&first, Some(check.clone())).await.unwrap();
        assert_eq!(check.pin(), Some(key.public().id()));
        // The same session's checker against a host with another key, then one with no proof.
        let other = {
            let k = PqSecret::from_seed([9; 32]);
            let backend = Arc::new(Backend { mode: Answers::Real, key: k, ed: instance::generate().1, served: Arc::default() });
            Host::start(&local(NetConfig::host(SecretKey::generate())), backend).await.unwrap()
        };
        assert!(matches!(dial(&other, Some(check.clone())).await, Err(skwod_net::NetError::HostProof)));
        let (old, served, _) = host(Answers::Old).await;
        assert!(matches!(dial(&old, Some(check.clone())).await, Err(skwod_net::NetError::HostProof)));
        assert_eq!(served.load(Ordering::SeqCst), 0);
        for h in [first, other, old] {
            h.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_old_member_still_works_with_a_new_host() {
        let (host, served, _) = host(Answers::Real).await;
        assert!(dial(&host, None).await.unwrap().ends_with("ok"));
        assert_eq!(served.load(Ordering::SeqCst), 1);
        host.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_member_works_with_an_old_host_until_a_key_is_pinned() {
        let (host, served, key) = host(Answers::Old).await;
        let check = PinnedHostCheck::new(None);
        assert!(dial(&host, Some(check.clone())).await.unwrap().ends_with("ok"));
        assert_eq!(check.state().status, HostPqStatus::Classical, "shown as not post-quantum");
        // Once pinned, an old host (or anything stripping the proof) is refused: no downgrade.
        let pinned = PinnedHostCheck::new(Some(key.public().id()));
        assert!(matches!(dial(&host, Some(pinned)).await, Err(skwod_net::NetError::HostProof)));
        assert_eq!(served.load(Ordering::SeqCst), 1);
        host.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_proof_made_on_another_tls_session_fails() {
        let (host, served, key) = host(Answers::Replayed).await;
        let pinned = PinnedHostCheck::new(Some(key.public().id()));
        assert!(matches!(dial(&host, Some(pinned)).await, Err(skwod_net::NetError::HostProof)));
        // Even with nothing pinned, a proof that does not verify is refused.
        assert!(matches!(dial(&host, Some(PinnedHostCheck::new(None))).await, Err(skwod_net::NetError::HostProof)));
        assert_eq!(served.load(Ordering::SeqCst), 0, "no request (and no token) was sent");
        host.shutdown().await;
    }
}
