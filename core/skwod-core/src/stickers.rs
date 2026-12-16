//! 0.57: a skwod's custom stickers (`docs/FFI-CHANGES.md`, "0.57: custom stickers";
//! `docs/SECURITY.md` → "Stickers (0.57)").
//!
//! A sticker is a small picture a skwod keeps for its members to send. It is sealed here under
//! the skwod's space key, bound to the skwod and to its own id; the host stores ciphertext only.
//! SENDING one is not part of this surface: the app sends the picture as an ordinary encrypted
//! attachment, so every app version shows it.

use crate::{CoreError, SkwodClient};

/// One entry of a skwod's sticker list (`sticker_list`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StickerRef {
    /// The sticker's id (a lowercase UUID). A sticker is never replaced: what an app has opened
    /// under an id it can keep, and drop when the id is no longer listed.
    pub id: String,
    /// The host's time of the addition (unix ms). Stickers are listed oldest first.
    pub created_at: i64,
}

/// A sticker, opened on this device (`sticker`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Sticker {
    pub id: String,
    /// Its name: no control characters, at most 32 characters. May be empty. Others chose it:
    /// show it as text only.
    pub name: String,
    /// `image/png`, `image/gif` or `image/webp`, by the picture's first bytes.
    pub mime: String,
    /// Who added it, as their app sealed it (the host checked they hold Manage Server).
    pub added_by: String,
    /// The picture, at most `max_sticker_bytes()`. Decode it bounded.
    pub image: Vec<u8>,
}

/// Largest sticker picture the core seals or accepts, in bytes.
#[uniffi::export]
pub fn max_sticker_bytes() -> u32 {
    skwod_sync::MAX_STICKER_IMAGE as u32
}

/// What kind of picture a sticker may be made from, by its first bytes: `image/png`,
/// `image/gif` or `image/webp`; `None` for anything else (it would be refused).
#[uniffi::export]
pub fn sticker_mime(image: Vec<u8>) -> Option<String> {
    skwod_sync::sticker_mime(&image).map(str::to_string)
}

#[uniffi::export(async_runtime = "tokio")]
impl SkwodClient {
    /// Which custom stickers a skwod has, oldest first (members only). An older host: none.
    pub async fn sticker_list(&self, server_id: String) -> Result<Vec<StickerRef>, CoreError> {
        let r = self.engine.lock().await.sticker_list(&server_id).await?;
        Ok(r.into_iter().map(|s| StickerRef { id: s.id, created_at: s.created_at }).collect())
    }

    /// Fetch and open one sticker. `None`: it was removed, or this device cannot open it (the
    /// skwod's space key has not arrived yet, the record was tampered with or is not a picture).
    pub async fn sticker(&self, server_id: String, sticker_id: String) -> Result<Option<Sticker>, CoreError> {
        let r = self.engine.lock().await.sticker(&server_id, &sticker_id).await?;
        Ok(r.map(|s| Sticker { id: s.id, name: s.name, mime: s.mime, added_by: s.by, image: s.image }))
    }

    /// Add a sticker to a skwod: a PNG, GIF or WebP of at most `max_sticker_bytes()` and a name
    /// (1 to 32 characters once cleaned). Sealed under the skwod's space key; the host lets only
    /// the owner and members with Manage Server (or Administrator) store it — anyone else gets
    /// "http status 403"; a skwod that already keeps 60 gets "http status 409". Returns its id.
    pub async fn add_sticker(&self, server_id: String, name: String, image: Vec<u8>) -> Result<String, CoreError> {
        Ok(self.engine.lock().await.add_sticker(&server_id, &name, &image).await?)
    }

    /// Remove a sticker from a skwod (Manage Server; "http status 403" otherwise, "404" if it is
    /// already gone). Pictures already sent with it are messages of their own and stay.
    pub async fn remove_sticker(&self, server_id: String, sticker_id: String) -> Result<(), CoreError> {
        Ok(self.engine.lock().await.remove_sticker(&server_id, &sticker_id).await?)
    }
}
