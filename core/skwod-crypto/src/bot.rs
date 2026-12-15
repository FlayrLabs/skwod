//! Bots (docs/BOTS.md): the signed records that decide which channels a bot may be keyed for.
//!
//! - A **bot approval** is signed by one of the bot creator's devices. It names the server, the
//!   bot account, the creator, the bot device's identity key, the exact (sorted) channel list and
//!   the permissions, under the domain `"skwod-bot-approval-v1"`. Members' apps hand a channel
//!   key to a bot device only for a channel IN that signed list, so the host can neither widen a
//!   bot's channels nor swap its key.
//! - A **setup code** (80 bits, made by the creator's app, never sent to the host) ties the bot
//!   device that registers to the creator who made it: the host only ever sees
//!   [`bot_setup_id`] (a hash), and the bot proves its identity key with [`bot_key_mac`] under
//!   the code. The creator's app checks that MAC before it signs an approval, so the host cannot
//!   register a key of its own choosing in the bot's place.
//! - The skwod owner turns bots on or off with an owner statement of kind [`STATEMENT_BOTS`]
//!   (`crate::link::OwnerStatement`), body [`bots_body`].

use sha2::{Digest, Sha256};

use crate::link::{framed, is_canonical_signature, mac, mac_ok, normalize_code};
use libsignal_protocol::IdentityKey;

const BOT_APPROVAL_TAG: &[u8] = b"skwod-bot-approval-v1";
const BOT_SETUP_ID_TAG: &[u8] = b"skwod-bot-setup-id-v1";
const BOT_KEY_TAG: &[u8] = b"skwod-bot-key-v1";
const BOT_FP_TAG: &[u8] = b"skwod-bot-fingerprint-v1";
const BOT_CREATOR_TAG: &[u8] = b"skwod-bot-creator-v1";

/// Version of the bot-approval layout this build signs and accepts.
pub const BOT_APPROVAL_V1: u8 = 1;

/// Permission bits a bot may hold. The values are the server's permission bits
/// (`READ_MESSAGES`, `SEND_MESSAGES`, `ATTACH_FILES`, `ADD_REACTIONS`), so one mask means the
/// same thing on the host and in the signed approval.
pub const BOT_READ: u32 = 128;
pub const BOT_SEND: u32 = 64;
pub const BOT_ATTACH: u32 = 256;
pub const BOT_REACT: u32 = 512;
/// The most a bot can ever hold. Never Manage anything, Administrator, Mention Everyone, Kick,
/// Ban, Invites, Connect or Speak.
pub const BOT_MAX_PERMISSIONS: u32 = BOT_READ | BOT_SEND | BOT_ATTACH | BOT_REACT;
/// The most channels one approval may list.
pub const MAX_BOT_CHANNELS: usize = 200;
/// Longest id field an approval carries.
pub const MAX_BOT_ID: usize = 128;

/// Kind of the owner statement that turns bots on or off for a skwod (`object` is empty).
pub const STATEMENT_BOTS: &str = "bots";

/// Kind of the owner statement that removes one bot for good (`object` is the bot's id): every
/// member's device refuses that bot's approvals from then on, even if a host lists it again.
pub const STATEMENT_BOT_REMOVED: &str = "bot-removed";
/// Device-signed op a bot answers a login challenge with (target: the challenge nonce).
pub const BOT_LOGIN_OP: &str = "bot-login";

/// The canonical body of a [`STATEMENT_BOT_REMOVED`] statement: the newest approval seq the owner
/// saw for the bot.
pub fn bot_removed_body(seq: u64) -> String {
    format!("{{\"seq\":{seq}}}")
}

/// `seq` from a [`STATEMENT_BOT_REMOVED`] body, only in its canonical form.
pub fn parse_bot_removed_body(body: &str) -> Option<u64> {
    let n: u64 = body.strip_prefix("{\"seq\":")?.strip_suffix('}')?.parse().ok()?;
    (bot_removed_body(n) == body).then_some(n)
}

/// The canonical body of a [`STATEMENT_BOTS`] statement.
pub fn bots_body(enabled: bool) -> String {
    format!("{{\"enabled\":{enabled}}}")
}

/// `enabled` from a [`STATEMENT_BOTS`] body, only if the body is exactly a canonical form.
pub fn parse_bots_body(body: &str) -> Option<bool> {
    match body {
        "{\"enabled\":true}" => Some(true),
        "{\"enabled\":false}" => Some(false),
        _ => None,
    }
}

/// A **bot approval**: one of the creator's devices vouching for one bot device and the exact
/// channels and permissions it may be keyed for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotApproval {
    pub v: u8,
    pub server_id: String,
    pub bot_user_id: String,
    pub creator_user_id: String,
    /// The bot device's libsignal identity key (serialized public key).
    pub bot_identity_key: Vec<u8>,
    /// Strictly ascending (sorted, no duplicates): the canonical form is the only one accepted.
    pub channel_ids: Vec<String>,
    /// A subset of [`BOT_MAX_PERMISSIONS`] that includes [`BOT_READ`].
    pub permissions: u32,
    /// Strictly increasing per bot, chosen by the signer. The newest wins.
    pub seq: u64,
    /// The signer's clock, unix ms.
    pub at: i64,
    /// The creator's device that signed.
    pub device_id: String,
}

impl BotApproval {
    /// The bytes the creator's device signs. Every field, length-prefixed, in order; the channel
    /// list as a count followed by each id.
    pub fn message(&self) -> Vec<u8> {
        let count = (self.channel_ids.len() as u32).to_be_bytes();
        let v = [self.v];
        let mut parts: Vec<&[u8]> = vec![
            &v,
            self.server_id.as_bytes(),
            self.bot_user_id.as_bytes(),
            self.creator_user_id.as_bytes(),
            &self.bot_identity_key,
            &count,
        ];
        for c in &self.channel_ids {
            parts.push(c.as_bytes());
        }
        let perms = self.permissions.to_be_bytes();
        let seq = self.seq.to_be_bytes();
        let at = self.at.to_be_bytes();
        parts.extend_from_slice(&[&perms[..], &seq[..], &at[..], self.device_id.as_bytes()]);
        framed(BOT_APPROVAL_TAG, &parts)
    }

    /// Within the bounds every reader holds an approval to. Says nothing about the signer.
    pub fn well_formed(&self) -> bool {
        let id_ok = |s: &str| !s.is_empty() && s.len() <= MAX_BOT_ID;
        self.v == BOT_APPROVAL_V1
            && id_ok(&self.server_id)
            && id_ok(&self.bot_user_id)
            && id_ok(&self.creator_user_id)
            && id_ok(&self.device_id)
            && self.bot_user_id != self.creator_user_id
            && !self.bot_identity_key.is_empty()
            && self.bot_identity_key.len() <= 64
            && self.channel_ids.len() <= MAX_BOT_CHANNELS
            && self.channel_ids.iter().all(|c| id_ok(c))
            && self.channel_ids.windows(2).all(|w| w[0] < w[1])
            && self.permissions & !BOT_MAX_PERMISSIONS == 0
            && self.permissions & BOT_READ != 0
            && self.seq > 0
            && self.at > 0
    }

    /// Is `signature` this approval, well formed, signed by the device whose identity key is
    /// `identity_key`? Whether that device is the creator's is the CALLER's check.
    pub fn verify(&self, identity_key: &[u8], signature: &[u8]) -> bool {
        let Ok(identity) = IdentityKey::decode(identity_key) else { return false };
        self.well_formed() && is_canonical_signature(signature) && identity.public_key().verify_signature(&self.message(), signature)
    }

    /// Does this approval let its bot be keyed for `channel_id`?
    pub fn covers(&self, channel_id: &str) -> bool {
        self.channel_ids.binary_search_by(|c| c.as_str().cmp(channel_id)).is_ok()
    }
}

/// Sort and deduplicate a channel list into the canonical form an approval carries.
pub fn canonical_channels(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids.dedup();
    ids
}

/// The id a bot setup is known by on the host: a hash of its code, so the host learns nothing
/// that would let it make a [`bot_key_mac`].
pub fn bot_setup_id(code: &str) -> String {
    let d = Sha256::digest(framed(BOT_SETUP_ID_TAG, &[normalize_code(code).as_bytes()]));
    d[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Bot device → creator: proof that this identity key was registered by whoever holds `code`.
pub fn bot_key_mac(code: &str, server_id: &str, bot_user_id: &str, identity_key: &[u8]) -> Vec<u8> {
    mac(code, &framed(BOT_KEY_TAG, &[server_id.as_bytes(), bot_user_id.as_bytes(), identity_key]))
}

pub fn verify_bot_key_mac(code: &str, server_id: &str, bot_user_id: &str, identity_key: &[u8], tag: &[u8]) -> bool {
    mac_ok(code, &framed(BOT_KEY_TAG, &[server_id.as_bytes(), bot_user_id.as_bytes(), identity_key]), tag)
}

/// Creator → bot device: proof that the device signing the bot's approval is the one the code
/// was made on, so the bot does not take the host's word for who its creator is.
pub fn bot_creator_mac(code: &str, server_id: &str, bot_user_id: &str, creator_user_id: &str, creator_identity_key: &[u8]) -> Vec<u8> {
    mac(code, &framed(BOT_CREATOR_TAG, &[server_id.as_bytes(), bot_user_id.as_bytes(), creator_user_id.as_bytes(), creator_identity_key]))
}

pub fn verify_bot_creator_mac(code: &str, server_id: &str, bot_user_id: &str, creator_user_id: &str, creator_identity_key: &[u8], tag: &[u8]) -> bool {
    mac_ok(code, &framed(BOT_CREATOR_TAG, &[server_id.as_bytes(), bot_user_id.as_bytes(), creator_user_id.as_bytes(), creator_identity_key]), tag)
}

/// A short, human-comparable fingerprint of a bot device's identity key: 24 hex digits in six
/// groups. `skwod-bot init` prints it and the creator's app shows it.
pub fn bot_fingerprint(identity_key: &[u8]) -> String {
    let d = Sha256::digest(framed(BOT_FP_TAG, &[identity_key]));
    d[..12].chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::{self, OwnerStatement};
    use crate::SignalStore;

    fn approval(device: &str, bot_ik: Vec<u8>) -> BotApproval {
        BotApproval {
            v: BOT_APPROVAL_V1,
            server_id: "s1".into(),
            bot_user_id: "b1".into(),
            creator_user_id: "u1".into(),
            bot_identity_key: bot_ik,
            channel_ids: vec!["c1".into(), "c2".into()],
            permissions: BOT_READ | BOT_SEND,
            seq: 3,
            at: 5000,
            device_id: device.into(),
        }
    }

    #[test]
    fn bot_approval_binds_every_field() {
        let creator = SignalStore::generate();
        let bot = SignalStore::generate();
        let a = approval("d1", bot.identity_key());
        let sig = creator.sign_bot_approval(&a).unwrap();
        let ik = creator.identity_key();
        assert!(a.verify(&ik, &sig));
        let changed: Vec<BotApproval> = vec![
            BotApproval { v: 2, ..a.clone() },
            BotApproval { server_id: "s2".into(), ..a.clone() },
            BotApproval { bot_user_id: "b2".into(), ..a.clone() },
            BotApproval { creator_user_id: "u2".into(), ..a.clone() },
            BotApproval { bot_identity_key: SignalStore::generate().identity_key(), ..a.clone() },
            BotApproval { channel_ids: vec!["c1".into()], ..a.clone() },
            BotApproval { channel_ids: vec!["c1".into(), "c2".into(), "c3".into()], ..a.clone() },
            BotApproval { permissions: BOT_READ, ..a.clone() },
            BotApproval { seq: 4, ..a.clone() },
            BotApproval { at: 5001, ..a.clone() },
            BotApproval { device_id: "d2".into(), ..a.clone() },
        ];
        for other in &changed {
            assert!(!other.verify(&ik, &sig), "{other:?} verified under a signature over {a:?}");
        }
        // A channel list cannot be re-split: ["c1c2"] is not ["c1","c2"].
        assert!(!BotApproval { channel_ids: vec!["c1c2".into()], ..a.clone() }.verify(&ik, &sig));
        // Another key is refused, and so is a malleated encoding.
        assert!(!a.verify(&bot.identity_key(), &sig));
        let high = link::tests::malleate(&sig).unwrap();
        assert!(!a.verify(&ik, &high));
        // Not interchangeable with an owner statement or member approval by the same key.
        let st = OwnerStatement {
            v: link::OWNER_STATEMENT_V1,
            kind: STATEMENT_BOTS.into(),
            server_id: "s1".into(),
            object: String::new(),
            body: bots_body(true),
            seq: 3,
            at: 5000,
            device_id: "d1".into(),
        };
        assert!(!st.verify(&ik, &sig));
        assert!(!link::verify_member_approval(&ik, "s1", "b1", "u1", 5000, &sig));
    }

    #[test]
    fn only_canonical_bounded_approvals_are_well_formed() {
        let creator = SignalStore::generate();
        let ik = SignalStore::generate().identity_key();
        let base = approval("d1", ik);
        assert!(base.well_formed());
        let bad: Vec<BotApproval> = vec![
            // unsorted, duplicated
            BotApproval { channel_ids: vec!["c2".into(), "c1".into()], ..base.clone() },
            BotApproval { channel_ids: vec!["c1".into(), "c1".into()], ..base.clone() },
            // management bits, no read
            BotApproval { permissions: BOT_READ | 1, ..base.clone() },
            BotApproval { permissions: BOT_READ | 8192, ..base.clone() },
            BotApproval { permissions: BOT_SEND, ..base.clone() },
            BotApproval { permissions: BOT_READ | 2048, ..base.clone() },
            // the bot is its own creator; empty ids; zero seq
            BotApproval { creator_user_id: "b1".into(), ..base.clone() },
            BotApproval { server_id: String::new(), ..base.clone() },
            BotApproval { channel_ids: vec![String::new()], ..base.clone() },
            BotApproval { seq: 0, ..base.clone() },
            BotApproval { bot_identity_key: vec![], ..base.clone() },
            BotApproval { channel_ids: (0..=MAX_BOT_CHANNELS).map(|i| format!("c{i:04}")).collect(), ..base.clone() },
        ];
        for a in &bad {
            assert!(!a.well_formed(), "{a:?}");
            assert!(!a.verify(&creator.identity_key(), &creator.sign_bot_approval(a).unwrap()), "{a:?}");
        }
        // An empty channel list is allowed (a bot with no channels yet).
        assert!(BotApproval { channel_ids: vec![], ..base.clone() }.well_formed());
        assert!(base.covers("c1") && base.covers("c2") && !base.covers("c3") && !base.covers("c"));
        assert_eq!(canonical_channels(vec!["b".into(), "a".into(), "b".into()]), vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn setup_code_binds_the_bot_key_and_the_host_sees_only_a_hash() {
        let code = link::generate_code();
        let ik = SignalStore::generate().identity_key();
        let tag = bot_key_mac(&code, "s1", "b1", &ik);
        assert!(verify_bot_key_mac(&code, "s1", "b1", &ik, &tag));
        // Typed with other separators and case, the same code.
        assert!(verify_bot_key_mac(&code.to_lowercase().replace('-', " "), "s1", "b1", &ik, &tag));
        assert!(!verify_bot_key_mac(&code, "s1", "b1", &SignalStore::generate().identity_key(), &tag));
        assert!(!verify_bot_key_mac(&code, "s2", "b1", &ik, &tag));
        assert!(!verify_bot_key_mac(&code, "s1", "b2", &ik, &tag));
        assert!(!verify_bot_key_mac(&link::generate_code(), "s1", "b1", &ik, &tag));
        // The reverse direction: the creator's device, and nothing else, under the same code.
        let creator_ik = SignalStore::generate().identity_key();
        let ctag = bot_creator_mac(&code, "s1", "b1", "u1", &creator_ik);
        assert!(verify_bot_creator_mac(&code, "s1", "b1", "u1", &creator_ik, &ctag));
        assert!(!verify_bot_creator_mac(&code, "s1", "b1", "u2", &creator_ik, &ctag));
        assert!(!verify_bot_creator_mac(&code, "s1", "b1", "u1", &ik, &ctag));
        assert!(!verify_bot_key_mac(&code, "s1", "b1", &creator_ik, &ctag));
        // The id is stable under the code's typed form and unrelated to the MAC key.
        assert_eq!(bot_setup_id(&code), bot_setup_id(&code.to_lowercase()));
        assert_ne!(bot_setup_id(&code), link::pair_offer_id(&code));
        assert_eq!(bot_setup_id(&code).len(), 32);
        assert_eq!(bot_fingerprint(&ik).len(), 29);
        assert_ne!(bot_fingerprint(&ik), bot_fingerprint(&SignalStore::generate().identity_key()));
    }

    #[test]
    fn bot_removed_body_is_canonical_only() {
        assert_eq!(parse_bot_removed_body(&bot_removed_body(7)), Some(7));
        assert_eq!(parse_bot_removed_body(&bot_removed_body(0)), Some(0));
        for bad in ["{\"seq\": 7}", "{\"seq\":07}", "{\"seq\":-1}", "{}", "", "{\"seq\":7,\"x\":1}"] {
            assert_eq!(parse_bot_removed_body(bad), None, "{bad}");
        }
    }

    #[test]
    fn bots_body_is_canonical_only() {
        assert_eq!(parse_bots_body(&bots_body(true)), Some(true));
        assert_eq!(parse_bots_body(&bots_body(false)), Some(false));
        for bad in ["{\"enabled\": true}", "{\"enabled\":1}", "{}", "", "{\"enabled\":true,\"x\":1}"] {
            assert_eq!(parse_bots_body(bad), None, "{bad}");
        }
    }
}
