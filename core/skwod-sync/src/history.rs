//! Message history for a newly added device: the ARCHIVE (docs/HISTORY-TRANSFER.md).
//!
//! The approving device reads its decrypted cache, writes the rows it may hand over as
//! length-prefixed records, cuts them into chunks, pads each chunk to a size bucket and seals it
//! under a fresh random 32-byte archive key (ChaCha20-Poly1305, `skwod_crypto::aead`). The
//! chunks go to the host as ordinary blobs; the archive key, the manifest and the digest of every
//! sealed chunk travel only inside the sealed `HistoryOffer` (`engine/history.rs`).
//!
//! What binds a chunk to its transfer:
//! - its AAD: `skwod/history-v1|<transfer id>|<index>|<last 0/1>|<sha256 of the manifest>`, so a
//!   chunk moved to another transfer or another position, or a non-final chunk passed off as the
//!   last one, does not open;
//! - the offer lists every chunk's blob id, sealed length and SHA-256, so the host cannot swap,
//!   drop, add or reorder chunks without the importer noticing before it opens anything;
//! - the last chunk ends with an `End` record naming how many rows the whole archive holds.
//!
//! The manifest is fixed when the export starts (plaintext metadata only: ids, devices, window,
//! time), so the export streams: one chunk is built, sealed and uploaded at a time and nothing is
//! written to disk. The chunk count and digests are known only at the end and travel in the offer.
//!
//! The format is versioned (`v`, the chunk magic) and every record is length-prefixed, so a later
//! version can add fields (postcard ignores trailing bytes of a record) and record kinds (an
//! unknown kind is skipped by its length).

use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use skwod_crypto::aead;

/// Archive format version (manifest `v`, offer `v`).
pub const HISTORY_V1: u8 = 1;
/// The AAD prefix of a sealed chunk (the number registry's `skwod/history-v1`).
pub const AAD_PREFIX: &str = "skwod/history-v1";
/// First bytes of every chunk's plaintext.
const CHUNK_MAGIC: &[u8; 4] = b"SKH1";

/// Owner decisions (0.57 plan, question 12): on by default, the last 90 days, at most 200 MB.
pub const DEFAULT_WINDOW_DAYS: u32 = 90;
/// The other ranges the apps offer ("everything" is `None`).
pub const SHORT_WINDOW_DAYS: u32 = 30;
/// The most an export writes, in record bytes (before padding and sealing).
pub const DEFAULT_MAX_BYTES: u64 = 200 * 1024 * 1024;
/// The most one conversation contributes, in record bytes.
pub const MAX_SCOPE_BYTES: u64 = 20 * 1024 * 1024;
/// The longest window that can be asked for (about 100 years: "everything" in practice).
pub const MAX_WINDOW_DAYS: u32 = 36_500;

/// Chunk sizes: a chunk holds at most this much before padding…
pub const MAX_CHUNK_PLAIN: usize = 8 * 1024 * 1024;
/// …and at least this much is always allowed (a record is at most ~160 KiB).
pub const MIN_CHUNK_PLAIN: usize = 256 * 1024;
/// What the IMPORTER accepts, whatever the offer says.
pub const MAX_CHUNK_SEALED: u64 = 16 * 1024 * 1024 + 4096;
pub const MAX_ARCHIVE_SEALED: u64 = 256 * 1024 * 1024;
pub const MAX_CHUNKS: usize = 1024;
pub const MAX_ROWS: u64 = 2_000_000;
pub const MAX_ROWS_PER_SCOPE: u64 = 250_000;
pub const MAX_SCOPES: usize = 20_000;
pub const MAX_REACTIONS_PER_MESSAGE: usize = 64;
/// An id (message, author, reply target, device) longer than this is refused.
pub const MAX_ID: usize = 128;
/// The manifest is small; a larger one is refused.
const MAX_MANIFEST: usize = 4096;

/// What the export fixes before the first chunk is sealed. Its SHA-256 is in every chunk's AAD.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HistoryManifest {
    pub v: u8,
    pub transfer_id: [u8; 16],
    /// The request this answers (the importer accepts an offer only for a request it made).
    pub request_id: [u8; 16],
    /// The exporting device and the one it is for: an archive made for one device is refused by
    /// any other.
    pub from_device: String,
    pub to_device: String,
    /// The range asked for; `None` = everything.
    pub window_days: Option<u32>,
    /// The exporter's clock when it started, unix ms.
    pub created_at: i64,
}

impl HistoryManifest {
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("manifest serialization is infallible")
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_MANIFEST {
            return None;
        }
        postcard::from_bytes::<Self>(bytes).ok().filter(|m| m.v == HISTORY_V1 && valid_id(&m.from_device) && valid_id(&m.to_device))
    }
}

/// SHA-256 of `bytes` (a manifest, a sealed chunk).
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(bytes).into()
}

/// The AAD of chunk `index` of `transfer_id`; `last` is set on the final chunk only.
pub fn chunk_aad(transfer_id: &[u8; 16], index: u32, last: bool, manifest_hash: &[u8; 32]) -> Vec<u8> {
    format!("{AAD_PREFIX}|{}|{index}|{}|{}", hex::encode(transfer_id), u8::from(last), hex::encode(manifest_hash)).into_bytes()
}

/// One message as the exporting device holds it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HistoryRow {
    /// `channel:<id>` or `dm:<id>`.
    pub scope: String,
    pub message_id: String,
    pub author_id: Option<String>,
    /// The time the exporter files the row under (for a DM: when it reached that device).
    pub created_at: i64,
    pub updated_at: i64,
    /// When the exporting device first had it. The cache does not record this separately yet,
    /// so it is `created_at` today; carried so that retention (`RETENTION.md`), when it lands,
    /// can drop rows by it on both sides.
    pub first_seen_at: i64,
    /// Direct messages: when the sender says it was sent.
    pub sent_at: Option<i64>,
    pub edited: bool,
    /// A deleted message travels as a tombstone (no body), so a later resend cannot bring it back.
    pub deleted_at: Option<i64>,
    pub reply_to: Option<String>,
    pub body: Option<String>,
}

/// One reaction the exporting device holds for a message it exports.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HistoryReaction {
    pub message_id: String,
    pub user_id: String,
    pub emoji_hash: String,
    pub emoji: Option<String>,
}

/// A record of the archive. Append new kinds at the end only.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum HistoryRecord {
    Row(HistoryRow),
    /// Reactions for rows of `scope` exported before this record.
    Reactions { scope: String, list: Vec<HistoryReaction> },
    /// Last record of the last chunk: how many rows the whole archive holds.
    End { rows: u64 },
}

/// `len (4 bytes, big-endian) ‖ postcard(record)`.
pub fn encode_record(record: &HistoryRecord) -> Vec<u8> {
    let body = postcard::to_stdvec(record).expect("record serialization is infallible");
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

/// The chunk size and padding bucket for a host whose per-file limit is `limit` bytes (`None`:
/// the host does not say). A padded, sealed chunk never exceeds the limit.
pub fn chunk_plan(limit: Option<u64>) -> (usize, usize) {
    let cap = limit.unwrap_or(4 * 1024 * 1024).min(MAX_CHUNK_PLAIN as u64) as usize;
    let bucket = if cap >= 2 * 1024 * 1024 { 1024 * 1024 } else { 64 * 1024 };
    let target = ((cap / bucket) * bucket).saturating_sub(4).max(MIN_CHUNK_PLAIN);
    (target, bucket)
}

/// Collects encoded records into one chunk's body.
pub struct ChunkBuilder {
    target: usize,
    body: Vec<u8>,
    records: u32,
}

impl ChunkBuilder {
    pub fn new(target: usize) -> Self {
        let mut body = Vec::with_capacity(target.min(1024 * 1024));
        body.extend_from_slice(CHUNK_MAGIC);
        Self { target, body, records: 0 }
    }

    /// Would `encoded` still fit? An empty chunk takes any record.
    pub fn fits(&self, encoded: &[u8]) -> bool {
        self.records == 0 || self.body.len() + encoded.len() <= self.target
    }

    pub fn push(&mut self, encoded: &[u8]) {
        self.body.extend_from_slice(encoded);
        self.records += 1;
    }

    pub fn is_empty(&self) -> bool {
        self.records == 0
    }

    pub fn len(&self) -> usize {
        self.body.len()
    }

    /// The chunk body, leaving this builder empty.
    pub fn take(&mut self) -> Vec<u8> {
        let mut fresh = Vec::with_capacity(self.target.min(1024 * 1024));
        fresh.extend_from_slice(CHUNK_MAGIC);
        self.records = 0;
        std::mem::replace(&mut self.body, fresh)
    }
}

/// Pad `body` (`len ‖ body ‖ zeros`, to a multiple of `bucket`) and seal it.
pub fn seal_chunk(key: &[u8; 32], aad: &[u8], body: &[u8], bucket: usize) -> Vec<u8> {
    let mut padded = (body.len() as u32).to_be_bytes().to_vec();
    padded.extend_from_slice(body);
    let bucket = bucket.max(1);
    padded.resize(padded.len().div_ceil(bucket) * bucket, 0);
    aead::seal(key, aad, &padded)
}

/// Why a chunk was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkError {
    /// It does not open under this transfer's key at this position (or was altered).
    Sealed,
    /// It opens but is not a chunk of this format.
    Format,
}

/// Open a sealed chunk and read its records. A record of a kind this version does not know is
/// skipped (by its length); a truncated record refuses the chunk.
pub fn open_chunk(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<HistoryRecord>, ChunkError> {
    let padded = aead::open(key, aad, sealed).ok_or(ChunkError::Sealed)?;
    let len = u32::from_be_bytes(padded.get(..4).ok_or(ChunkError::Format)?.try_into().map_err(|_| ChunkError::Format)?) as usize;
    let body = padded.get(4..4usize.checked_add(len).ok_or(ChunkError::Format)?).ok_or(ChunkError::Format)?;
    let mut rest = body.strip_prefix(CHUNK_MAGIC.as_slice()).ok_or(ChunkError::Format)?;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let n = u32::from_be_bytes(rest.get(..4).ok_or(ChunkError::Format)?.try_into().map_err(|_| ChunkError::Format)?) as usize;
        let record = rest.get(4..4usize.checked_add(n).ok_or(ChunkError::Format)?).ok_or(ChunkError::Format)?;
        if let Ok(r) = postcard::from_bytes::<HistoryRecord>(record) {
            out.push(r);
        }
        rest = &rest[4 + n..];
    }
    Ok(out)
}

/// An id as the archive may carry it: 1–128 bytes, no control characters.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && !id.chars().any(char::is_control)
}

/// What a scope names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryScope<'a> {
    Channel(&'a str),
    Dm(&'a str),
}

/// `channel:<canonical channel id>` or `dm:<conversation id>` (letters, digits, `-`, `_`; at most
/// 128). Anything else (an `aux:` scope, a made-up one) is not history.
pub fn parse_scope(scope: &str) -> Option<HistoryScope<'_>> {
    if let Some(id) = scope.strip_prefix("channel:") {
        return crate::cache::canonical_channel_id(id).then_some(HistoryScope::Channel(id));
    }
    let id = scope.strip_prefix("dm:")?;
    (!id.is_empty() && id.len() <= MAX_ID && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')).then_some(HistoryScope::Dm(id))
}

/// Does `row` keep to the archive's shape (ids, sizes, times; `now` is unix ms)? The importer
/// checks every row; the exporter writes only rows that pass.
pub fn row_is_well_formed(row: &HistoryRow, now: i64) -> bool {
    const SKEW: i64 = 10 * 60 * 1000;
    parse_scope(&row.scope).is_some()
        && valid_id(&row.message_id)
        && row.author_id.as_deref().is_some_and(valid_id)
        && row.author_id.as_deref() != Some(crate::SYSTEM_AUTHOR)
        && row.reply_to.as_deref().is_none_or(valid_id)
        && row.body.as_ref().is_none_or(|b| b.len() <= crate::engine::MAX_TEXT)
        && row.created_at > 0
        && row.created_at <= now + SKEW
        && (row.deleted_at.is_some() || row.body.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(scope: &str, id: &str, body: &str) -> HistoryRow {
        HistoryRow {
            scope: scope.into(),
            message_id: id.into(),
            author_id: Some("bob".into()),
            created_at: 1_000,
            updated_at: 1_000,
            first_seen_at: 1_000,
            sent_at: None,
            edited: false,
            deleted_at: None,
            reply_to: None,
            body: Some(body.into()),
        }
    }

    const CH: &str = "channel:7f0c2a8e-1d2b-4c3d-9e8f-0a1b2c3d4e5f";

    #[test]
    fn a_chunk_opens_only_under_its_own_transfer_position_and_finality() {
        let key = [3u8; 32];
        let (t1, t2) = ([1u8; 16], [2u8; 16]);
        let mh = sha256(b"manifest");
        let mut b = ChunkBuilder::new(MIN_CHUNK_PLAIN);
        b.push(&encode_record(&HistoryRecord::Row(row(CH, "m1", "hello"))));
        let body = b.take();
        let sealed = seal_chunk(&key, &chunk_aad(&t1, 0, false, &mh), &body, 64 * 1024);
        assert_eq!(sealed.len() % 1024, 28, "padded to the bucket (nonce + tag on top)");
        assert_eq!(open_chunk(&key, &chunk_aad(&t1, 0, false, &mh), &sealed).unwrap().len(), 1);
        // Moved to another transfer, another index, passed off as the last one, or under another manifest.
        assert_eq!(open_chunk(&key, &chunk_aad(&t2, 0, false, &mh), &sealed), Err(ChunkError::Sealed));
        assert_eq!(open_chunk(&key, &chunk_aad(&t1, 1, false, &mh), &sealed), Err(ChunkError::Sealed));
        assert_eq!(open_chunk(&key, &chunk_aad(&t1, 0, true, &mh), &sealed), Err(ChunkError::Sealed));
        assert_eq!(open_chunk(&key, &chunk_aad(&t1, 0, false, &sha256(b"other")), &sealed), Err(ChunkError::Sealed));
        // Another key, a flipped bit, a cut.
        assert_eq!(open_chunk(&[4u8; 32], &chunk_aad(&t1, 0, false, &mh), &sealed), Err(ChunkError::Sealed));
        let mut bad = sealed.clone();
        bad[40] ^= 1;
        assert_eq!(open_chunk(&key, &chunk_aad(&t1, 0, false, &mh), &bad), Err(ChunkError::Sealed));
        assert_eq!(open_chunk(&key, &chunk_aad(&t1, 0, false, &mh), &sealed[..sealed.len() - 1]), Err(ChunkError::Sealed));
    }

    #[test]
    fn records_round_trip_and_unknown_kinds_are_skipped() {
        let key = [5u8; 32];
        let aad = chunk_aad(&[0; 16], 0, true, &[0; 32]);
        let mut b = ChunkBuilder::new(MIN_CHUNK_PLAIN);
        let r = HistoryRecord::Row(row(CH, "m1", "hi"));
        b.push(&encode_record(&r));
        // A record of a kind a later version added: tag 200, some bytes.
        let mut future = 5u32.to_be_bytes().to_vec();
        future.extend_from_slice(&[200, 1, 2, 3, 4]);
        b.push(&future);
        let reactions = HistoryRecord::Reactions { scope: CH.into(), list: vec![HistoryReaction { message_id: "m1".into(), user_id: "bob".into(), emoji_hash: "h".into(), emoji: Some("x".into()) }] };
        b.push(&encode_record(&reactions));
        b.push(&encode_record(&HistoryRecord::End { rows: 1 }));
        let sealed = seal_chunk(&key, &aad, &b.take(), 1024 * 1024);
        assert_eq!(open_chunk(&key, &aad, &sealed).unwrap(), vec![r, reactions, HistoryRecord::End { rows: 1 }]);
        // A record cut short refuses the chunk.
        let mut b = ChunkBuilder::new(MIN_CHUNK_PLAIN);
        b.push(&[0, 0, 0, 50, 1, 2]);
        let sealed = seal_chunk(&key, &aad, &b.take(), 1024);
        assert_eq!(open_chunk(&key, &aad, &sealed), Err(ChunkError::Format));
        // Opens, but is not a chunk (no magic).
        let sealed = seal_chunk(&key, &aad, b"nope", 1024);
        assert_eq!(open_chunk(&key, &aad, &sealed), Err(ChunkError::Format));
    }

    #[test]
    fn a_later_version_can_append_fields_to_a_row() {
        #[derive(Serialize)]
        struct RowV2 {
            base: HistoryRow,
            thread_root: Option<String>,
        }
        // postcard writes the enum tag then the fields in order: an extra trailing field is
        // ignored by this version.
        let mut bytes = vec![0u8]; // HistoryRecord::Row
        bytes.extend(postcard::to_stdvec(&RowV2 { base: row(CH, "m1", "hi"), thread_root: Some("t".into()) }).unwrap());
        assert_eq!(postcard::from_bytes::<HistoryRecord>(&bytes).unwrap(), HistoryRecord::Row(row(CH, "m1", "hi")));
    }

    #[test]
    fn chunk_sizes_follow_the_hosts_limit() {
        for limit in [1024 * 1024u64, 3 * 1024 * 1024, 100 * 1024 * 1024] {
            let (target, bucket) = chunk_plan(Some(limit));
            let padded = (4 + target).div_ceil(bucket) * bucket;
            assert!(padded as u64 + 28 <= limit + 1024, "{limit}: a full chunk stays inside the host's limit");
        }
        assert_eq!(chunk_plan(Some(100 * 1024 * 1024)).0, MAX_CHUNK_PLAIN - 4);
        assert!(chunk_plan(None).0 >= MIN_CHUNK_PLAIN);
        let mut b = ChunkBuilder::new(MIN_CHUNK_PLAIN);
        let big = encode_record(&HistoryRecord::Row(row(CH, "m", &"x".repeat(200_000))));
        assert!(b.fits(&big), "an empty chunk takes any record");
        b.push(&big);
        assert!(!b.fits(&big));
    }

    #[test]
    fn scopes_and_rows_are_checked() {
        assert_eq!(parse_scope(CH), Some(HistoryScope::Channel("7f0c2a8e-1d2b-4c3d-9e8f-0a1b2c3d4e5f")));
        assert_eq!(parse_scope("dm:abc-123_x"), Some(HistoryScope::Dm("abc-123_x")));
        for bad in ["aux:7f0c2a8e-1d2b-4c3d-9e8f-0a1b2c3d4e5f", "channel:general", "channel:7F0C2A8E-1D2B-4C3D-9E8F-0A1B2C3D4E5F", "dm:", "dm:a:b", "dm:../x", "x"] {
            assert!(parse_scope(bad).is_none(), "{bad}");
        }
        let now = 10_000;
        assert!(row_is_well_formed(&row(CH, "m1", "hi"), now));
        let mut r = row(CH, "m1", "hi");
        r.author_id = Some(crate::SYSTEM_AUTHOR.into());
        assert!(!row_is_well_formed(&r, now), "nothing in an archive is a core row");
        let mut r = row(CH, "m1", "hi");
        r.body = Some("x".repeat(crate::engine::MAX_TEXT + 1));
        assert!(!row_is_well_formed(&r, now));
        let mut r = row(CH, "m1", "hi");
        r.created_at = now + 3_600_000;
        assert!(!row_is_well_formed(&r, now), "dated in the future");
        let mut r = row(CH, "", "hi");
        r.message_id = "a\u{0}b".into();
        assert!(!row_is_well_formed(&r, now));
        let mut r = row(CH, "m1", "hi");
        r.body = None;
        assert!(!row_is_well_formed(&r, now), "a row without a body must be a tombstone");
        r.deleted_at = Some(5);
        assert!(row_is_well_formed(&r, now));
    }

    #[test]
    fn a_manifest_for_another_version_is_refused() {
        let m = HistoryManifest { v: HISTORY_V1, transfer_id: [1; 16], request_id: [2; 16], from_device: "a1".into(), to_device: "a2".into(), window_days: Some(90), created_at: 5 };
        assert_eq!(HistoryManifest::decode(&m.encode()), Some(m.clone()));
        let mut v2 = m.clone();
        v2.v = 2;
        assert_eq!(HistoryManifest::decode(&v2.encode()), None);
        assert_eq!(HistoryManifest::decode(&vec![0u8; MAX_MANIFEST + 1]), None);
    }
}
