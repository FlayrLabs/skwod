//! skwod-sync — the client-side data/sync engine shared by all native apps (ADR-001).
//!
//! - [`cache`] — SQLCipher-encrypted local store: decrypted messages, structure, sessions,
//!   and the optimistic-write outbox. The platform `KeyStore` supplies the 32-byte cache key
//!   (Secure Enclave / StrongBox gated); nothing here persists plaintext outside that store.
//!
//! - [`client`] / [`realtime`] — REST + WebSocket clients (ciphertext in, ciphertext out).
//! - [`engine`] — the E2EE session manager: libsignal (via `skwod-crypto`) wired to the server's
//!   key directory and sealed mailbox.
//! - [`beacon`] — the decentralized address beacon.
//! - [`history`] — the sealed archive that carries message history to a newly added device.
//!
//! See `docs/SECURITY.md` for what is and is not Signal-grade here.

pub mod beacon;
pub mod cache;
pub mod client;
pub mod engine;
pub mod history;
mod outbound;
pub mod realtime;

pub use cache::{Cache, CacheError};
pub use client::{valid_blob_id, ApiClient, ChunkOutcome, ClientError, Session, Unanswered, Unsent, CLIENT_BUILD};
pub use engine::{
    is_undecryptable, undecryptable_body, DeviceInfo, DeviceState, KeyTrouble, MemorySentStore, OutgoingRow, ResentMessage, RetryEvent, SavedApi, SentStore, StateSink, SENT_RETENTION_MS, UNDECRYPTABLE_TAG,
};
pub use engine::{
    BodyKind, ChannelDelete, ChannelPage, ChannelPlaintext, DmConversation, DmOp, DmOpKind, Engine, EngineError, EventSink, InboundDm, InboundMessage, InboundReport, InboxOutcome, LoadOutcome, PageCursor, PairPoll, PeerId, Reaction,
    SecurityNotice, SystemEvent, Traffic, MAX_GROUP_DM, MAX_REPORT_EXCERPT, MAX_TEXT, PAGE, PAIR_NONCE_MISMATCH, ROTATION_KEY_HEADER, SELF_AUTHOR, SYSTEM_AUTHOR, SYSTEM_TAG, HIDDEN_KINDS, SHOWN_KINDS,
};
pub use engine::{ChainStore, ChainWrite, ChannelIntegrity, CHECKPOINT_PREFIX, MAILBOX_UNAVAILABLE, MAILBOX_UNREADABLE, SESSION_FAILED, SESSION_UNCONFIRMED};
pub use engine::{clean_sticker_name, sticker_mime, OpenedSticker, StickerEntry, MAX_STICKER_IMAGE, MAX_STICKER_NAME};
pub use engine::{plan_access, read_access, AccessKind, ChannelAccessMode, ChannelOverride};
pub use realtime::{RealtimeClient, RtEvent};
pub use engine::{checked_channel_name, PinRecord, DELETE_CHANNEL_OP, MAX_PINS};
pub use engine::{DmRing, CAP_DM_CALLS, MAX_CALL_PEOPLE};
pub use engine::{RetentionChange, RetentionPolicy, RETENTION_OP};
pub use engine::{CancelledTransfer, ExportJob, HistoryChunk, ImportJob, IncomingRequest, IncomingState, TransferState, STATUS_CANCELLED, STATUS_DECLINED, STATUS_FAILED, STATUS_IMPORTED};
