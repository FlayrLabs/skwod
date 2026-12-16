//! 0.57: a skwod's custom stickers. docs/SECURITY.md → "Stickers (0.57)".
//!
//! A sticker is sealed like a skwod's name: AEAD under the space key, the AAD bound to the skwod
//! AND to the sticker's id (`skwod/sticker-v1|<server id>|<sticker id>`). The host stores the
//! ciphertext and decides who may add or remove one (Manage Server). It cannot read a sticker,
//! its name or who added it, alter one, or serve one under another skwod or another id. It can
//! withhold one, or keep serving one that was removed: a sticker is a picture to send, not a
//! statement, so nothing more is built on it.
//!
//! A sticker is never replaced (the host refuses an id that exists), so a record a device has
//! opened once never needs fetching again: there is no version and nothing is persisted here.
//! The core does not decode pictures. It checks the size and the first bytes (PNG, GIF or WebP);
//! the apps decode, bounded.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use skwod_crypto::aead;

use super::{enc, Engine, EngineError};

/// Largest sticker picture the core seals or accepts, in bytes. The host refuses a larger record.
pub const MAX_STICKER_IMAGE: usize = 512 * 1024;
/// Longest sticker name, in characters.
pub const MAX_STICKER_NAME: usize = 32;
/// Stickers listed per skwod, at most (the host keeps 60).
const MAX_STICKERS_LISTED: usize = 200;

/// AAD of a sealed sticker: bound to the skwod and to the sticker's id.
pub(super) fn sticker_aad(server_id: &str, sticker_id: &str) -> Vec<u8> {
    format!("skwod/sticker-v1|{server_id}|{sticker_id}").into_bytes()
}

/// What a sealed sticker holds.
#[derive(Serialize, Deserialize)]
pub(super) struct StickerV1 {
    pub name: String,
    /// `image/png`, `image/gif` or `image/webp`, as the first bytes say.
    pub mime: String,
    /// Who added it, as the adder's app said (the host checked their permission, nobody else can).
    pub by: String,
    pub image: Vec<u8>,
}

/// One entry of a skwod's sticker list, as the host gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StickerEntry {
    pub id: String,
    /// The host's time of the addition (unix ms): the order stickers are shown in.
    pub created_at: i64,
}

/// A sticker as this device opened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedSticker {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub by: String,
    pub image: Vec<u8>,
}

/// What kind of picture these bytes are, by how they begin: the three a sticker may be.
pub fn sticker_mime(image: &[u8]) -> Option<&'static str> {
    if image.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    if image.starts_with(b"GIF87a") || image.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if image.len() >= 12 && image.starts_with(b"RIFF") && &image[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

/// A name as it is kept: no control characters, trimmed, at most [`MAX_STICKER_NAME`] characters.
pub fn clean_sticker_name(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(MAX_STICKER_NAME).collect::<String>().trim().to_string()
}

/// A sticker id as the host takes it: a lowercase hyphenated UUID.
fn is_sticker_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// A fresh random sticker id (UUID version 4).
fn new_sticker_id() -> String {
    let mut b: [u8; 16] = rand::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

impl Engine {
    /// Seal a sticker for `server_id` under `sticker_id`. Nothing is stored here.
    pub(super) fn seal_sticker(key: &[u8; 32], server_id: &str, sticker_id: &str, name: &str, image: &[u8], by: &str) -> Result<String, EngineError> {
        if image.is_empty() || image.len() > MAX_STICKER_IMAGE {
            return Err(EngineError::Protocol("a sticker is a picture of at most 512 KB"));
        }
        let mime = sticker_mime(image).ok_or(EngineError::Protocol("a sticker is a PNG, GIF or WebP picture"))?;
        let name = clean_sticker_name(name);
        if name.is_empty() {
            return Err(EngineError::Protocol("a sticker needs a name"));
        }
        let plain = postcard::to_stdvec(&StickerV1 { name, mime: mime.to_string(), by: by.to_string(), image: image.to_vec() }).map_err(|_| EngineError::Serde)?;
        Ok(B64.encode(aead::seal(key, &sticker_aad(server_id, sticker_id), &plain)))
    }

    /// Open a sealed sticker as the host serves it: it must be for THIS skwod and THIS id, under
    /// the skwod's space key, no larger than [`MAX_STICKER_IMAGE`], and really one of the three
    /// picture kinds (what the record says it is does not count: the bytes do).
    pub(super) fn open_sticker(&self, server_id: &str, sticker_id: &str, sealed_b64: &str) -> Option<OpenedSticker> {
        let key = *self.spaces.get(server_id)?;
        let bytes = B64.decode(sealed_b64).ok()?;
        let plain = aead::open(&key, &sticker_aad(server_id, sticker_id), &bytes)?;
        let sticker: StickerV1 = postcard::from_bytes(&plain).ok()?;
        if sticker.image.is_empty() || sticker.image.len() > MAX_STICKER_IMAGE {
            return None;
        }
        let mime = sticker_mime(&sticker.image)?;
        let name = clean_sticker_name(&sticker.name);
        Some(OpenedSticker { id: sticker_id.to_string(), name, mime: mime.to_string(), by: sticker.by.chars().take(64).collect(), image: sticker.image })
    }

    /// Which stickers a skwod has, oldest first. An older host without stickers: none.
    pub async fn sticker_list(&self, server_id: &str) -> Result<Vec<StickerEntry>, EngineError> {
        let listed = match self.api.get(&format!("/api/servers/{}/stickers", enc(server_id))).await {
            Ok(v) => v,
            Err(crate::ClientError::Status { status: 404 | 405, .. }) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        Ok(listed["stickers"]
            .as_array()
            .into_iter()
            .flatten()
            .take(MAX_STICKERS_LISTED)
            .filter_map(|s| Some(StickerEntry { id: s["id"].as_str().filter(|id| is_sticker_id(id))?.to_string(), created_at: s["created_at"].as_i64()? }))
            .collect())
    }

    /// Fetch and open one sticker. `None`: it is gone, or this device cannot open it (no space
    /// key yet, tampered with, not a picture).
    pub async fn sticker(&self, server_id: &str, sticker_id: &str) -> Result<Option<OpenedSticker>, EngineError> {
        if !is_sticker_id(sticker_id) || !self.spaces.contains_key(server_id) {
            return Ok(None);
        }
        let record = match self.api.get(&format!("/api/servers/{}/stickers/{}", enc(server_id), enc(sticker_id))).await {
            Ok(v) => v,
            Err(crate::ClientError::Status { status: 404 | 405, .. }) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(record["sticker_ciphertext"].as_str().and_then(|sealed| self.open_sticker(server_id, sticker_id, sealed)))
    }

    /// Add a sticker to a skwod. Sealed under the space key; the host lets only the owner and
    /// members with Manage Server store it. Returns the new sticker's id.
    pub async fn add_sticker(&self, server_id: &str, name: &str, image: &[u8]) -> Result<String, EngineError> {
        let key = *self.spaces.get(server_id).ok_or(EngineError::Protocol("no space key for server"))?;
        let by = self.local()?.user_id;
        let id = new_sticker_id();
        let sealed = Self::seal_sticker(&key, server_id, &id, name, image, &by)?;
        self.api.put(&format!("/api/servers/{}/stickers/{}", enc(server_id), enc(&id)), serde_json::json!({ "sticker_ciphertext": sealed })).await?;
        Ok(id)
    }

    /// Remove a sticker from a skwod (Manage Server). Pictures already sent with it stay.
    pub async fn remove_sticker(&self, server_id: &str, sticker_id: &str) -> Result<(), EngineError> {
        if !is_sticker_id(sticker_id) {
            return Err(EngineError::Protocol("not a sticker id"));
        }
        self.api.delete(&format!("/api/servers/{}/stickers/{}", enc(server_id), enc(sticker_id))).await?;
        Ok(())
    }
}
