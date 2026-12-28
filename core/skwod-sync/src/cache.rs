//! Encrypted local cache — the on-device store behind every native client.
//!
//! The whole SQLite file is SQLCipher-encrypted under a 32-byte key held by the platform key
//! store (Secure Enclave / StrongBox gated). Inside it, message CONTENT is stored decrypted —
//! that's the point of a local cache — so the database key is the only thing standing between
//! a stolen device image and the plaintext. Never write cache contents elsewhere.
//!
//! Tables: kv (engine state), profiles, servers, channels, conversations, messages,
//! outbox (optimistic sends awaiting server ack), sessions (serialized ratchet / sender-key
//! state, opaque blobs owned by the engine).

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    /// SQLite said "file is not a database" under this key: the key is wrong (or the header is
    /// gone). Busy, locked and I/O failures are [`CacheError::Db`], never this.
    #[error("wrong cache key or corrupt database")]
    BadKey,
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    /// 0.58: an id that is not a canonical channel id (a lowercase, hyphenated UUID) was given
    /// to a call that deletes by it. Nothing was touched.
    #[error("not a channel id")]
    BadChannelId,
}

/// Is `id` a canonical channel id — exactly what the server mints (`Uuid::new_v4().to_string()`:
/// lowercase, hyphenated)? Anything that deletes local state by a channel id requires this, so a
/// host-chosen string (empty, `:`, a fragment of other keys) can never select other rows.
pub fn canonical_channel_id(id: &str) -> bool {
    skwod_crypto::Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id)
}

/// The key-value keys that belong to channel `id` (and nothing else): its reactions, the sync
/// cursors of its chat and aux scopes, an unfinished first read, its clear marker, the name this device last saw, and
/// (0.58) its thread follow flags and thread read markers.
pub fn channel_kv_keys(id: &str) -> [String; 8] {
    [
        format!("reactions:{id}"),
        format!("sync-cursor:channel:{id}"),
        format!("sync-cursor:aux:{id}"),
        format!("sync-walk:channel:{id}"),
        format!("cleared-at:{id}"),
        format!("known-channel:{id}"),
        format!("thread-follow:{id}"),
        format!("thread-read:{id}"),
    ]
}

/// v1: `messages.message_id` was a global primary key. v2: the key is `(scope, message_id)`, so an
/// id chosen by one conversation's sender can never address a row of another conversation. v3:
/// the `chain_rows` table (channel-chain rows, `engine/chanchain.rs`). Additive: created where
/// missing on every open, so a v2 build that opens the file (and sets the version back to 2)
/// ignores it and a v3 build finds it again as it was.
const SCHEMA_VERSION: i64 = 3;

/// Rebuild a v1 `messages` table under the `(scope, message_id)` key. Every v1 row is kept (ids
/// were globally unique there, so no two rows can collide under the wider key).
const MIGRATE_MESSAGES_V2: &str = "
BEGIN;
CREATE TABLE messages_v2 (
  message_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  author_id TEXT,
  content TEXT,
  reply_to_id TEXT,
  is_edited INTEGER NOT NULL DEFAULT 0,
  is_pinned INTEGER NOT NULL DEFAULT 0,
  deleted_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (scope, message_id)
);
INSERT INTO messages_v2 (message_id, scope, author_id, content, reply_to_id, is_edited, is_pinned, deleted_at, created_at, updated_at)
  SELECT message_id, scope, author_id, content, reply_to_id, is_edited, is_pinned, deleted_at, created_at, updated_at FROM messages;
DROP TABLE messages;
ALTER TABLE messages_v2 RENAME TO messages;
COMMIT;
";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS profiles (
  user_id TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  display_name TEXT,
  status TEXT,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS servers (
  server_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS channels (
  channel_id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  position INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS conversations (
  conversation_id TEXT PRIMARY KEY,
  is_group INTEGER NOT NULL,
  name TEXT,
  participants TEXT NOT NULL,     -- JSON array of user ids
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
  message_id TEXT NOT NULL,
  scope TEXT NOT NULL,            -- 'channel:<id>' or 'dm:<id>'
  author_id TEXT,
  content TEXT,                   -- decrypted plaintext (NULL for tombstones)
  reply_to_id TEXT,
  is_edited INTEGER NOT NULL DEFAULT 0,
  is_pinned INTEGER NOT NULL DEFAULT 0,
  deleted_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  kind INTEGER NOT NULL DEFAULT 0, -- 0 = a message; 1 / 2 = a row the CORE wrote (see KIND_*)
  PRIMARY KEY (scope, message_id)
);
CREATE INDEX IF NOT EXISTS idx_messages_scope ON messages(scope, created_at);
CREATE TABLE IF NOT EXISTS outbox (
  local_id TEXT PRIMARY KEY,
  scope TEXT NOT NULL,
  content TEXT NOT NULL,
  reply_to_id TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sent (
  key TEXT PRIMARY KEY,           -- engine-defined: 'dm:<id>' / 'ch:<channel>:<id>' / 'env:<hash>'
  value BLOB NOT NULL,            -- what was sent, to send it again (pruned after ~30 days)
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sent_created ON sent(created_at);
CREATE TABLE IF NOT EXISTS chain_rows (
  key TEXT PRIMARY KEY,           -- engine-defined (chanchain.rs)
  value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY,    -- engine-defined, e.g. 'dr:<user>:<device>' / 'sk:<scope>:<sender>'
  state BLOB NOT NULL,            -- serialized ratchet/sender-key state (engine-owned format)
  updated_at INTEGER NOT NULL
);
";

/// A cached (already decrypted) message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedMessage {
    pub message_id: String,
    pub scope: String,
    pub author_id: Option<String>,
    pub content: Option<String>,
    pub reply_to_id: Option<String>,
    pub is_edited: bool,
    pub is_pinned: bool,
    pub deleted_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    /// What wrote this row ([`KIND_PLAIN`] for every message). Read back from the cache; on
    /// the way in it is honoured only by [`Cache::insert_core_row`] — every other writer
    /// stores a plain message whatever this says.
    pub kind: u8,
}

/// A message: something a person (this account or a peer) sent.
pub const KIND_PLAIN: u8 = 0;
/// A security / membership notice the core wrote into the conversation.
pub const KIND_SYSTEM: u8 = 1;
/// The core's stand-in for a message this device could not decrypt.
pub const KIND_UNDECRYPTABLE: u8 = 2;

/// Body prefixes only the core may write. What a row IS is its `kind` column, never its text —
/// but the apps of builds ≤ 43 told a system row by this text, and nothing a peer sends should
/// even look like one: a message body that starts with one of these is stored with its leading
/// control character removed, so it reads as the plain text it is.
const RESERVED_PREFIXES: [&str; 2] = [crate::SYSTEM_TAG, crate::UNDECRYPTABLE_TAG];

/// `text` as a MESSAGE may carry it: unchanged, unless it starts with a prefix reserved for
/// rows the core writes — then without the control character that makes it one.
pub fn neutralize_reserved(text: &str) -> &str {
    if RESERVED_PREFIXES.iter().any(|p| text.starts_with(p)) {
        &text[1..]
    } else {
        text
    }
}

/// An optimistic send waiting for the server's ack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxItem {
    pub local_id: String,
    pub scope: String,
    pub content: String,
    pub reply_to_id: Option<String>,
    pub created_at: i64,
}

pub struct Cache {
    conn: Connection,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

impl Cache {
    /// Open (creating if needed) the encrypted cache at `path` under `key`.
    /// A wrong key surfaces as [`CacheError::BadKey`], not garbage reads.
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self, CacheError> {
        let conn = Connection::open(path)?;
        // Keying must happen before any other statement touches the file.
        conn.pragma_update(None, "key", format!("x'{}'", hex::encode(key)))?;
        // Probe: with the wrong key this fails with "file is not a database". ONLY that is a wrong
        // key (audit M2): a file that is busy (another process holds a lock: the notification
        // extension), an I/O error or a damaged journal is an error the caller retries later,
        // never a reason to set the file aside as if its key were lost.
        let probe: Result<i64, _> = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0));
        match probe {
            Ok(_) => {}
            Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase) => return Err(CacheError::BadKey),
            Err(e) => return Err(e.into()),
        }
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let has_messages: bool =
            conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'messages'", [], |r| r.get::<_, i64>(0))? > 0;
        if has_messages && version < 2 {
            if let Err(e) = conn.execute_batch(MIGRATE_MESSAGES_V2) {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
        }
        conn.execute_batch(SCHEMA)?;
        // Additive columns are added where missing rather than by schema version, so two
        // builds that each add one do not have to agree on a number.
        let has_sent_at: bool = conn.query_row("SELECT count(*) FROM pragma_table_info('messages') WHERE name = 'sent_at'", [], |r| r.get::<_, i64>(0))? > 0;
        if !has_sent_at {
            // When the SENDER says a direct message was sent (`created_at` is when it arrived).
            conn.execute_batch("ALTER TABLE messages ADD COLUMN sent_at INTEGER")?;
        }
        let has_kind: bool = conn.query_row("SELECT count(*) FROM pragma_table_info('messages') WHERE name = 'kind'", [], |r| r.get::<_, i64>(0))? > 0;
        if !has_kind {
            // What wrote the row. Until now a system row was told by its author and text; the
            // ones already here (written by the core of an earlier build, which never filed a
            // peer's message under the reserved author) are marked once.
            conn.execute_batch("ALTER TABLE messages ADD COLUMN kind INTEGER NOT NULL DEFAULT 0")?;
            conn.execute(
                "UPDATE messages SET kind = ?1 WHERE author_id = ?2 AND substr(content, 1, length(?3)) = ?3",
                params![KIND_SYSTEM as i64, crate::SYSTEM_AUTHOR, crate::SYSTEM_TAG],
            )?;
        }
        // 0.58 retention: when THIS device first stored each row (unix ms). Rows from before the
        // column existed, and any an older build wrote since, take the time they are first seen
        // with it, so a policy never deletes more on its first day than it says.
        let has_first_seen: bool =
            conn.query_row("SELECT count(*) FROM pragma_table_info('messages') WHERE name = 'first_seen_at'", [], |r| r.get::<_, i64>(0))? > 0;
        if !has_first_seen {
            conn.execute_batch("ALTER TABLE messages ADD COLUMN first_seen_at INTEGER")?;
        }
        // (The partial index is empty once this has run: opening a big cache does not read it all.)
        conn.execute_batch("CREATE INDEX IF NOT EXISTS idx_messages_not_seen ON messages(scope) WHERE first_seen_at IS NULL")?;
        conn.execute("UPDATE messages SET first_seen_at = ?1 WHERE first_seen_at IS NULL", params![now_ms()])?;
        conn.execute_batch("CREATE INDEX IF NOT EXISTS idx_messages_first_seen ON messages(scope, first_seen_at)")?;
        let has_transferred: bool =
            conn.query_row("SELECT count(*) FROM pragma_table_info('messages') WHERE name = 'transferred_from'", [], |r| r.get::<_, i64>(0))? > 0;
        if !has_transferred {
            // 0.57: the device a row was copied from by a history transfer (`history.rs`); NULL
            // for everything this device received itself. Such a row is shown as history and
            // proves nothing; a row received normally later replaces it.
            conn.execute_batch("ALTER TABLE messages ADD COLUMN transferred_from TEXT")?;
        }
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Self { conn })
    }

    // ---- kv ----

    pub fn kv_set(&self, key: &str, value: &str) -> Result<(), CacheError> {
        self.conn.execute(
            "INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn kv_get(&self, key: &str) -> Result<Option<String>, CacheError> {
        Ok(self.conn.query_row("SELECT value FROM kv WHERE key = ?", params![key], |r| r.get(0)).optional()?)
    }

    /// Tests only: make every kv read and write FAIL (the table is gone), as a damaged file would.
    #[doc(hidden)]
    pub fn break_kv_for_test(&self) {
        self.conn.execute_batch("DROP TABLE kv").expect("drop kv");
    }

    /// Tests only: make this file look like one written before rows had a `kind`.
    #[doc(hidden)]
    pub fn downgrade_for_test(&self) {
        self.conn.execute_batch("ALTER TABLE messages DROP COLUMN kind").expect("drop column");
    }

    // ---- messages ----

    /// Insert a message, or update the row with the same id **in the same scope by the same
    /// author**. A row is addressed by `(scope, message_id)`; an existing row is only modified when
    /// the incoming author is the stored author, so nobody can rewrite someone else's message by
    /// reusing its id. Returns whether a row was inserted or updated.
    pub fn upsert_message(&self, m: &CachedMessage) -> Result<bool, CacheError> {
        self.upsert_message_as(m, None)
    }

    /// [`Self::upsert_message`] where `self_user` is this account's user id: this account's own
    /// messages are stored under either that id (a sibling device's send, or a server tombstone) or
    /// the [`crate::SELF_AUTHOR`] sentinel (this device's send), and the two count as one author.
    ///
    /// Always a plain MESSAGE: a reserved body prefix is neutralized, the reserved system author
    /// is refused, and a row this replaces (a placeholder its author sent again) becomes a
    /// plain message too.
    pub fn upsert_message_as(&self, m: &CachedMessage, self_user: Option<&str>) -> Result<bool, CacheError> {
        if m.author_id.as_deref() == Some(crate::SYSTEM_AUTHOR) {
            return Ok(false);
        }
        let me = self_user.unwrap_or(crate::SELF_AUTHOR);
        let changed = self.conn.execute(
            "INSERT INTO messages (message_id, scope, author_id, content, reply_to_id, is_edited, is_pinned, deleted_at, created_at, updated_at, kind, first_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?13)
             ON CONFLICT (scope, message_id) DO UPDATE SET content = excluded.content, is_edited = excluded.is_edited,
                 is_pinned = excluded.is_pinned, deleted_at = excluded.deleted_at, updated_at = excluded.updated_at,
                 reply_to_id = COALESCE(messages.reply_to_id, excluded.reply_to_id), kind = 0, transferred_from = NULL
             WHERE messages.author_id IS excluded.author_id
                OR (messages.author_id IN (?11, ?12) AND excluded.author_id IN (?11, ?12))",
            params![
                m.message_id,
                m.scope,
                m.author_id,
                m.content.as_deref().map(neutralize_reserved),
                m.reply_to_id,
                m.is_edited as i64,
                m.is_pinned as i64,
                m.deleted_at,
                m.created_at,
                m.updated_at,
                crate::SELF_AUTHOR,
                me,
                now_ms()
            ],
        )?;
        Ok(changed > 0)
    }

    /// Insert a message only if `(scope, message_id)` is not already present; an existing row is
    /// never touched. Used for direct messages, whose ids are chosen by the sender and which have
    /// no edit path. Returns whether the row was inserted. Always a plain MESSAGE (see
    /// [`Self::upsert_message_as`]).
    pub fn insert_message_if_absent(&self, m: &CachedMessage) -> Result<bool, CacheError> {
        if m.author_id.as_deref() == Some(crate::SYSTEM_AUTHOR) {
            return Ok(false);
        }
        self.insert_row(m, KIND_PLAIN, m.content.as_deref().map(neutralize_reserved))
    }

    /// Insert a row the CORE itself made — a system notice ([`KIND_SYSTEM`]) or the stand-in
    /// for a message that could not be decrypted ([`KIND_UNDECRYPTABLE`]) — unless
    /// `(scope, message_id)` exists already (an existing row, of any kind, is never touched).
    /// This and [`Self::set_core_content`] are the only writers of a non-plain row: nothing a
    /// peer sends reaches them.
    pub fn insert_core_row(&self, m: &CachedMessage) -> Result<bool, CacheError> {
        if m.kind == KIND_PLAIN {
            return self.insert_message_if_absent(m);
        }
        self.insert_row(m, m.kind, m.content.as_deref())
    }

    fn insert_row(&self, m: &CachedMessage, kind: u8, content: Option<&str>) -> Result<bool, CacheError> {
        if kind == KIND_PLAIN {
            // A message this device received itself takes the place of a copy a history
            // transfer brought — only of such a copy, only by the same author (nobody else can
            // take over a transferred row by reusing its id), and never bringing back a message
            // the copy says was deleted.
            let replaced = self.conn.execute(
                "UPDATE messages SET content = CASE WHEN deleted_at IS NULL THEN ?4 ELSE NULL END, reply_to_id = COALESCE(reply_to_id, ?5), is_edited = ?6,
                     deleted_at = COALESCE(deleted_at, ?7), updated_at = ?9, transferred_from = NULL
                 WHERE scope = ?1 AND message_id = ?2 AND kind = 0 AND transferred_from IS NOT NULL AND author_id IS ?3",
                params![m.scope, m.message_id, m.author_id, content, m.reply_to_id, m.is_edited as i64, m.deleted_at, m.created_at, m.updated_at],
            )?;
            if replaced > 0 {
                return Ok(true);
            }
        }
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO messages (message_id, scope, author_id, content, reply_to_id, is_edited, is_pinned, deleted_at, created_at, updated_at, kind, first_seen_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                m.message_id,
                m.scope,
                m.author_id,
                content,
                m.reply_to_id,
                m.is_edited as i64,
                m.is_pinned as i64,
                m.deleted_at,
                m.created_at,
                m.updated_at,
                kind as i64,
                now_ms()
            ],
        )?;
        Ok(changed > 0)
    }

    // ---- 0.57: message history for a new device (`crate::history`) ----

    /// File a row a history transfer brought from our device `from` — only where nothing is
    /// filed under `(scope, message_id)` yet: a transferred row never replaces anything. Always a
    /// plain message (reserved prefixes neutralized, the system author refused). `first_seen_at`
    /// is when the SENDING device first stored it (retention runs from it, so the copy expires
    /// when the original does); never later than now. Returns whether it was inserted.
    pub fn insert_transferred(&self, m: &CachedMessage, sent_at: Option<i64>, first_seen_at: i64, from: &str) -> Result<bool, CacheError> {
        if m.author_id.as_deref() == Some(crate::SYSTEM_AUTHOR) {
            return Ok(false);
        }
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO messages (message_id, scope, author_id, content, reply_to_id, is_edited, is_pinned, deleted_at, created_at, updated_at, kind, sent_at, first_seen_at, transferred_from)
             VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 0, ?, ?, ?)",
            params![
                m.message_id,
                m.scope,
                m.author_id,
                m.content.as_deref().map(neutralize_reserved),
                m.reply_to_id,
                m.is_edited as i64,
                m.deleted_at,
                m.created_at,
                m.updated_at,
                sent_at,
                first_seen_at.min(now_ms()),
                from
            ],
        )?;
        Ok(changed > 0)
    }

    /// Every `channel:` and `dm:` scope with messages, and its newest message time, newest first.
    pub fn history_scopes(&self) -> Result<Vec<(String, i64)>, CacheError> {
        let mut stmt = self.conn.prepare(
            "SELECT scope, MAX(created_at) AS latest FROM messages WHERE kind = 0 AND (scope LIKE 'channel:%' OR scope LIKE 'dm:%')
             GROUP BY scope ORDER BY latest DESC",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Plain messages of `scope` from `since` on (ms, inclusive), newest first, strictly before
    /// `before` (`(created_at, message_id)`; `None`: from the newest), with each row's `sent_at`
    /// and when this device first stored it (`first_seen_at`; `created_at` if it never recorded one).
    pub fn history_rows(&self, scope: &str, since: i64, before: Option<(i64, &str)>, limit: usize) -> Result<Vec<(CachedMessage, Option<i64>, i64)>, CacheError> {
        let (bt, bid) = before.unwrap_or((i64::MAX, ""));
        let mut stmt = self.conn.prepare(
            "SELECT message_id, scope, author_id, content, reply_to_id, is_edited, is_pinned, deleted_at, created_at, updated_at, kind, sent_at, COALESCE(first_seen_at, created_at)
             FROM messages WHERE scope = ?1 AND kind = 0 AND created_at >= ?2
               AND (created_at < ?3 OR (created_at = ?3 AND ?4 != '' AND message_id < ?4))
             ORDER BY created_at DESC, message_id DESC LIMIT ?5",
        )?;
        let rows = stmt.query_map(params![scope, since, bt, bid, limit as i64], |r| {
            Ok((
                CachedMessage {
                    message_id: r.get(0)?,
                    scope: r.get(1)?,
                    author_id: r.get(2)?,
                    content: r.get(3)?,
                    reply_to_id: r.get(4)?,
                    is_edited: r.get::<_, i64>(5)? == 1,
                    is_pinned: r.get::<_, i64>(6)? == 1,
                    deleted_at: r.get(7)?,
                    created_at: r.get(8)?,
                    updated_at: r.get(9)?,
                    kind: r.get::<_, i64>(10)? as u8,
                },
                r.get::<_, Option<i64>>(11)?,
                r.get::<_, i64>(12)?,
            ))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// How many plain messages `scope` holds from `since` on, and roughly their size as records.
    pub fn history_size(&self, scope: &str, since: i64) -> Result<(u64, u64), CacheError> {
        Ok(self.conn.query_row(
            "SELECT count(*), COALESCE(SUM(length(COALESCE(content, '')) + length(message_id) + 96), 0) FROM messages WHERE scope = ? AND kind = 0 AND created_at >= ?",
            params![scope, since],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
        )?)
    }

    /// The device each transferred row of `scope` among `ids` came from.
    pub fn transferred_from(&self, scope: &str, ids: &[&str]) -> Result<std::collections::HashMap<String, String>, CacheError> {
        let mut out = std::collections::HashMap::new();
        let mut stmt = self.conn.prepare("SELECT transferred_from FROM messages WHERE scope = ? AND message_id = ? AND transferred_from IS NOT NULL")?;
        for id in ids {
            if let Some(from) = stmt.query_row(params![scope, id], |r| r.get::<_, String>(0)).optional()? {
                out.insert(id.to_string(), from);
            }
        }
        Ok(out)
    }

    /// Does `scope` hold any transferred row? (A quick check before looking each one up.)
    pub fn has_transferred(&self, scope: &str) -> Result<bool, CacheError> {
        Ok(self.conn.query_row("SELECT EXISTS(SELECT 1 FROM messages WHERE scope = ? AND transferred_from IS NOT NULL)", params![scope], |r| r.get::<_, i64>(0))? == 1)
    }

    /// One message, if cached.
    pub fn message(&self, scope: &str, message_id: &str) -> Result<Option<CachedMessage>, CacheError> {
        Ok(self
            .conn
            .query_row(
                "SELECT message_id, scope, author_id, content, reply_to_id, is_edited, is_pinned, deleted_at, created_at, updated_at, kind
                 FROM messages WHERE scope = ? AND message_id = ?",
                params![scope, message_id],
                |r| {
                    Ok(CachedMessage {
                        message_id: r.get(0)?,
                        scope: r.get(1)?,
                        author_id: r.get(2)?,
                        content: r.get(3)?,
                        reply_to_id: r.get(4)?,
                        is_edited: r.get::<_, i64>(5)? == 1,
                        is_pinned: r.get::<_, i64>(6)? == 1,
                        deleted_at: r.get(7)?,
                        created_at: r.get(8)?,
                        updated_at: r.get(9)?,
                        kind: r.get::<_, i64>(10)? as u8,
                    })
                },
            )
            .optional()?)
    }

    /// Remove one message (a placeholder that was answered; a send that did not go out).
    /// Tombstone an EXISTING message (never a row the core wrote, never inserting one): its
    /// content goes and it is marked deleted at `at`. With `author` it applies only to a row by
    /// that author (`self_user` as in [`Self::upsert_message_as`]); without, to whoever wrote
    /// it. Returns whether a row changed.
    pub fn tombstone_message(&self, scope: &str, message_id: &str, author: Option<&str>, self_user: Option<&str>, at: i64) -> Result<bool, CacheError> {
        let me = self_user.unwrap_or(crate::SELF_AUTHOR);
        let changed = match author {
            None => self.conn.execute(
                "UPDATE messages SET content = NULL, deleted_at = ?3, updated_at = ?3 WHERE scope = ?1 AND message_id = ?2 AND kind = 0 AND deleted_at IS NULL",
                params![scope, message_id, at],
            )?,
            Some(author) => self.conn.execute(
                "UPDATE messages SET content = NULL, deleted_at = ?3, updated_at = ?3 WHERE scope = ?1 AND message_id = ?2 AND kind = 0 AND deleted_at IS NULL
                 AND (author_id IS ?4 OR (author_id IN (?5, ?6) AND ?4 IN (?5, ?6)))",
                params![scope, message_id, at, author, crate::SELF_AUTHOR, me],
            )?,
        };
        Ok(changed > 0)
    }

    pub fn delete_message(&self, scope: &str, message_id: &str) -> Result<(), CacheError> {
        self.conn.execute("DELETE FROM messages WHERE scope = ? AND message_id = ?", params![scope, message_id])?;
        Ok(())
    }

    /// Replace the content of an existing row, whoever its author is recorded as. For rows this
    /// device wrote itself (a placeholder's wording); never for content that came off the wire.
    pub fn set_content(&self, scope: &str, message_id: &str, content: &str) -> Result<(), CacheError> {
        self.conn.execute(
            "UPDATE messages SET content = ? WHERE scope = ? AND message_id = ? AND kind = 0",
            params![neutralize_reserved(content), scope, message_id],
        )?;
        Ok(())
    }

    /// New content for a row the core made (`kind` is not plain) — and only for such a row.
    pub fn set_core_content(&self, scope: &str, message_id: &str, kind: u8, content: &str) -> Result<(), CacheError> {
        self.conn.execute(
            "UPDATE messages SET content = ? WHERE scope = ? AND message_id = ? AND kind = ? AND kind != 0",
            params![content, scope, message_id, kind as i64],
        )?;
        Ok(())
    }

    /// When the sender says a message was sent (direct messages; `created_at` is the arrival).
    pub fn set_sent_at(&self, scope: &str, message_id: &str, sent_at: i64) -> Result<(), CacheError> {
        self.conn.execute("UPDATE messages SET sent_at = ? WHERE scope = ? AND message_id = ?", params![sent_at, scope, message_id])?;
        Ok(())
    }

    pub fn sent_at(&self, scope: &str, message_id: &str) -> Option<i64> {
        self.conn.query_row("SELECT sent_at FROM messages WHERE scope = ? AND message_id = ?", params![scope, message_id], |r| r.get(0)).ok().flatten()
    }

    /// Write the engine state and (if there is one) an outgoing message in ONE transaction:
    /// the ratchet that sealed a message is never on disk without the message, nor the message
    /// without the ratchet.
    pub fn persist_send(&self, session_id: &str, state: &[u8], row: Option<&CachedMessage>, chain: &[(String, Option<Vec<u8>>)]) -> Result<(), CacheError> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| {
            self.session_put(session_id, state, 0)?;
            if let Some(m) = row {
                self.insert_message_if_absent(m)?;
            }
            self.chain_apply(chain)?;
            Ok::<_, CacheError>(())
        })();
        match result.and_then(|()| Ok(self.conn.execute_batch("COMMIT")?)) {
            Ok(()) => Ok(()),
            // A COMMIT can fail too (the disk is full, another connection is reading), and SQLite
            // then leaves the transaction — and its lock on the file — open.
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// The engine state and the channel-chain rows that changed, in ONE transaction.
    pub fn store_state(&self, session_id: &str, state: &[u8], chain: &[(String, Option<Vec<u8>>)]) -> Result<(), CacheError> {
        self.persist_send(session_id, state, None, chain)
    }

    /// Every channel-chain row.
    pub fn chain_rows(&self) -> Result<Vec<(String, Vec<u8>)>, CacheError> {
        let mut stmt = self.conn.prepare("SELECT key, value FROM chain_rows")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Apply chain-row writes (`None` deletes; the key `*` deletes every row). Inside the
    /// caller's transaction.
    fn chain_apply(&self, chain: &[(String, Option<Vec<u8>>)]) -> Result<(), CacheError> {
        for (key, value) in chain {
            match (key.as_str(), value) {
                ("*", _) => {
                    self.conn.execute("DELETE FROM chain_rows", [])?;
                }
                (_, Some(v)) => {
                    self.conn.execute("INSERT INTO chain_rows (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", params![key, v])?;
                }
                (_, None) => {
                    self.conn.execute("DELETE FROM chain_rows WHERE key = ?", params![key])?;
                }
            }
        }
        Ok(())
    }

    // ---- sent store (what the engine can send again) ----

    pub fn sent_put(&self, key: &str, value: &[u8], at_ms: i64) -> Result<(), CacheError> {
        self.conn.execute(
            "INSERT INTO sent (key, value, created_at) VALUES (?, ?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value, created_at = excluded.created_at",
            params![key, value, at_ms],
        )?;
        Ok(())
    }

    pub fn sent_get(&self, key: &str) -> Result<Option<Vec<u8>>, CacheError> {
        Ok(self.conn.query_row("SELECT value FROM sent WHERE key = ?", params![key], |r| r.get(0)).optional()?)
    }

    pub fn sent_prune(&self, before_ms: i64) -> Result<(), CacheError> {
        self.conn.execute("DELETE FROM sent WHERE created_at < ?", params![before_ms])?;
        Ok(())
    }

    /// Newest-first page of messages in a scope, strictly older than `before` (ms).
    pub fn messages(&self, scope: &str, before: i64, limit: usize) -> Result<Vec<CachedMessage>, CacheError> {
        let mut stmt = self.conn.prepare(
            "SELECT message_id, scope, author_id, content, reply_to_id, is_edited, is_pinned, deleted_at, created_at, updated_at, kind
             FROM messages WHERE scope = ?1 AND created_at < ?2
               AND created_at >= COALESCE((SELECT created_at FROM messages WHERE scope = ?1 AND created_at < ?2
                                           ORDER BY created_at DESC, message_id DESC LIMIT 1 OFFSET ?3), -9223372036854775808)
             ORDER BY created_at DESC, message_id DESC",
        )?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = stmt.query_map(params![scope, before, (limit - 1) as i64], |r| {
            Ok(CachedMessage {
                message_id: r.get(0)?,
                scope: r.get(1)?,
                author_id: r.get(2)?,
                content: r.get(3)?,
                reply_to_id: r.get(4)?,
                is_edited: r.get::<_, i64>(5)? == 1,
                is_pinned: r.get::<_, i64>(6)? == 1,
                deleted_at: r.get(7)?,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
                kind: r.get::<_, i64>(10)? as u8,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Oldest message timestamp in a scope; `None` when empty.
    pub fn oldest_message_ts(&self, scope: &str) -> Result<Option<i64>, CacheError> {
        Ok(self.conn.query_row("SELECT MIN(created_at) FROM messages WHERE scope = ?", params![scope], |r| r.get(0))?)
    }

    /// Newest message timestamp in a scope (backfill cursor); 0 when empty.
    pub fn latest_message_ts(&self, scope: &str) -> Result<i64, CacheError> {
        Ok(self
            .conn
            .query_row("SELECT COALESCE(MAX(created_at), 0) FROM messages WHERE scope = ?", params![scope], |r| {
                r.get(0)
            })?)
    }

    // ---- outbox (optimistic writes) ----

    pub fn outbox_enqueue(&self, item: &OutboxItem) -> Result<(), CacheError> {
        self.conn.execute(
            "INSERT INTO outbox (local_id, scope, content, reply_to_id, created_at) VALUES (?, ?, ?, ?, ?)",
            params![item.local_id, item.scope, item.content, item.reply_to_id, item.created_at],
        )?;
        Ok(())
    }

    pub fn outbox_pending(&self) -> Result<Vec<OutboxItem>, CacheError> {
        let mut stmt = self
            .conn
            .prepare("SELECT local_id, scope, content, reply_to_id, created_at FROM outbox ORDER BY created_at")?;
        let rows = stmt.query_map([], |r| {
            Ok(OutboxItem {
                local_id: r.get(0)?,
                scope: r.get(1)?,
                content: r.get(2)?,
                reply_to_id: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Replace a queued item's content (its state, attempts, last error), keeping its place.
    pub fn outbox_update(&self, local_id: &str, content: &str) -> Result<(), CacheError> {
        self.conn.execute("UPDATE outbox SET content = ? WHERE local_id = ?", params![content, local_id])?;
        Ok(())
    }

    /// File a message under the SERVER's time for it (own sends are first cached under the
    /// local clock, which no other member's ordering shares).
    pub fn set_message_time(&self, scope: &str, message_id: &str, created_at: i64) -> Result<(), CacheError> {
        self.conn.execute("UPDATE messages SET created_at = ?, updated_at = MAX(updated_at, ?) WHERE scope = ? AND message_id = ?", params![created_at, created_at, scope, message_id])?;
        Ok(())
    }

    /// Change the text of an EXISTING message (or tombstone it, `content = None`) — only when
    /// `author` wrote it. Never inserts: an edit of a message this device does not hold, or of
    /// someone else's, changes nothing. `self_user` as in [`Self::upsert_message_as`]. Returns
    /// whether a row changed.
    pub fn revise_message(&self, scope: &str, message_id: &str, author: &str, self_user: Option<&str>, content: Option<&str>, at: i64) -> Result<bool, CacheError> {
        let me = self_user.unwrap_or(crate::SELF_AUTHOR);
        let changed = self.conn.execute(
            "UPDATE messages SET content = ?1, is_edited = CASE WHEN ?1 IS NULL THEN is_edited ELSE 1 END,
                    deleted_at = CASE WHEN ?1 IS NULL THEN ?2 ELSE deleted_at END, updated_at = ?2
             WHERE scope = ?3 AND message_id = ?4 AND deleted_at IS NULL
               AND kind = 0
               AND (author_id IS ?5 OR (author_id IN (?6, ?7) AND ?5 IN (?6, ?7)))",
            params![content.map(neutralize_reserved), at, scope, message_id, author, crate::SELF_AUTHOR, me],
        )?;
        Ok(changed > 0)
    }

    /// Swap the text of a message that has not been delivered yet (a queued send whose
    /// attachment placeholders were just resolved, or that was reworded while waiting). Not an
    /// edit: nobody has seen another version.
    pub fn replace_message_text(&self, scope: &str, message_id: &str, content: &str) -> Result<(), CacheError> {
        self.conn.execute(
            "UPDATE messages SET content = ? WHERE scope = ? AND message_id = ? AND deleted_at IS NULL AND kind = 0",
            params![neutralize_reserved(content), scope, message_id],
        )?;
        Ok(())
    }

    /// How many messages on this device name `id` anywhere in their body.
    pub fn messages_naming(&self, id: &str) -> Result<i64, CacheError> {
        Ok(self.conn.query_row("SELECT COUNT(*) FROM messages WHERE instr(content, ?) > 0", params![id], |r| r.get(0))?)
    }

    /// Remove one message outright (an expired story: nothing is left to show as "removed").
    pub fn remove_message(&self, scope: &str, message_id: &str) -> Result<(), CacheError> {
        self.conn.execute("DELETE FROM messages WHERE scope = ? AND message_id = ?", params![scope, message_id])?;
        Ok(())
    }

    /// Drop every cached message of `scope` written at or before `cutoff` — the channel was
    /// cleared then. Messages (and queued sends) from after the clear stay.
    ///
    /// Rows the CORE wrote about membership and security (system rows) are never part of a
    /// clear: whoever may clear a channel's messages may not thereby erase the record of who
    /// was let in or whose keys changed.
    pub fn clear_scope_before(&self, scope: &str, cutoff: i64) -> Result<usize, CacheError> {
        let n = self.conn.execute("DELETE FROM messages WHERE scope = ? AND created_at <= ? AND kind != ?", params![scope, cutoff, KIND_SYSTEM as i64])?;
        self.conn.execute("DELETE FROM outbox WHERE scope = ? AND created_at <= ?", params![scope, cutoff])?;
        Ok(n)
    }

    /// Ack: the server accepted the send — drop it from the outbox.
    /// One queued item, as it is on disk now.
    pub fn outbox_item(&self, local_id: &str) -> Result<Option<OutboxItem>, CacheError> {
        Ok(self
            .conn
            .query_row("SELECT local_id, scope, content, reply_to_id, created_at FROM outbox WHERE local_id = ?", params![local_id], |r| {
                Ok(OutboxItem { local_id: r.get(0)?, scope: r.get(1)?, content: r.get(2)?, reply_to_id: r.get(3)?, created_at: r.get(4)? })
            })
            .optional()?)
    }

    pub fn outbox_remove(&self, local_id: &str) -> Result<(), CacheError> {
        self.conn.execute("DELETE FROM outbox WHERE local_id = ?", params![local_id])?;
        Ok(())
    }

    /// Drop every cached message and any queued outbox item for a scope ('channel:<id>' / 'dm:<id>').
    /// Used after a server-side "clear channel/server" so the local view empties at once, not just on
    /// the next sync.
    pub fn clear_scope(&self, scope: &str) -> Result<(), CacheError> {
        self.conn.execute("DELETE FROM messages WHERE scope = ?", params![scope])?;
        self.conn.execute("DELETE FROM outbox WHERE scope = ?", params![scope])?;
        Ok(())
    }

    /// 0.58: forget everything this cache holds of one channel — its chat and aux scopes,
    /// queued sends, what was sent there (kept for resends), the channel row, and its key-value entries ([`channel_kv_keys`], exact keys
    /// only). One transaction: all of it or none. Refused ([`CacheError::BadChannelId`],
    /// touching nothing) unless `channel_id` is a canonical channel id.
    pub fn forget_channel(&self, channel_id: &str) -> Result<(), CacheError> {
        if !canonical_channel_id(channel_id) {
            return Err(CacheError::BadChannelId);
        }
        let tx = self.conn.unchecked_transaction()?;
        for scope in [format!("channel:{channel_id}"), format!("aux:{channel_id}")] {
            tx.execute("DELETE FROM messages WHERE scope = ?", params![scope])?;
            tx.execute("DELETE FROM outbox WHERE scope = ?", params![scope])?;
        }
        tx.execute("DELETE FROM channels WHERE channel_id = ?", params![channel_id])?;
        // What this device sent there, kept to send again (`ch:<channel>:<message id>`).
        tx.execute("DELETE FROM sent WHERE substr(key, 1, length(?1)) = ?1", params![format!("ch:{channel_id}:")])?;
        for key in channel_kv_keys(channel_id) {
            tx.execute("DELETE FROM kv WHERE key = ?", params![key])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// 0.58 threads: the newest `limit` rows of `scope` with only what the thread index needs —
    /// the text only of rows that carry a trailer (U+2063), so a scan never loads every long
    /// message of a channel.
    pub fn thread_rows(&self, scope: &str, limit: usize) -> Result<Vec<CachedMessage>, CacheError> {
        let mut stmt = self.conn.prepare(
            "SELECT message_id, scope, author_id, CASE WHEN instr(content, char(8291)) > 0 THEN content END, reply_to_id, is_edited, is_pinned, deleted_at, created_at, updated_at, kind
             FROM messages WHERE scope = ? ORDER BY created_at DESC, message_id DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![scope, limit as i64], |r| {
            Ok(CachedMessage {
                message_id: r.get(0)?,
                scope: r.get(1)?,
                author_id: r.get(2)?,
                content: r.get(3)?,
                reply_to_id: r.get(4)?,
                is_edited: r.get::<_, i64>(5)? != 0,
                is_pinned: r.get::<_, i64>(6)? != 0,
                deleted_at: r.get(7)?,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
                kind: r.get::<_, i64>(10)? as u8,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// 0.58 retention: delete every row of `scope` this device first stored before
    /// `first_seen_before` (unix ms, this device's clock), and what was sent there and kept for
    /// resends (`sent_prefix`, e.g. `ch:<channel>:`) from before then. Returns the ids removed.
    /// Never touches a `dm:` scope (refused, nothing done): retention covers channels only.
    pub fn purge_first_seen_before(&self, scope: &str, sent_prefix: &str, first_seen_before: i64) -> Result<Vec<String>, CacheError> {
        if !(scope.starts_with("channel:") || scope.starts_with("aux:")) || !sent_prefix.starts_with("ch:") {
            return Ok(Vec::new());
        }
        let tx = self.conn.unchecked_transaction()?;
        let ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT message_id FROM messages WHERE scope = ?1 AND first_seen_at < ?2 AND kind != ?3")?;
            let rows = stmt.query_map(params![scope, first_seen_before, KIND_SYSTEM as i64], |r| r.get(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        // The core's own membership and security notices stay (as with a clear).
        tx.execute("DELETE FROM messages WHERE scope = ?1 AND first_seen_at < ?2 AND kind != ?3", params![scope, first_seen_before, KIND_SYSTEM as i64])?;
        tx.execute("DELETE FROM sent WHERE substr(key, 1, length(?1)) = ?1 AND created_at < ?2", params![sent_prefix, first_seen_before])?;
        tx.commit()?;
        Ok(ids)
    }

    /// When this device first stored a row (tests and diagnostics).
    pub fn first_seen_at(&self, scope: &str, message_id: &str) -> Option<i64> {
        self.conn.query_row("SELECT first_seen_at FROM messages WHERE scope = ? AND message_id = ?", params![scope, message_id], |r| r.get(0)).ok().flatten()
    }

    /// Tests only: pretend a row was first stored at `at`.
    #[doc(hidden)]
    pub fn set_first_seen_for_test(&self, scope: &str, message_id: &str, at: i64) {
        self.conn.execute("UPDATE messages SET first_seen_at = ? WHERE scope = ? AND message_id = ?", params![at, scope, message_id]).expect("update");
    }

    /// Key-value entries whose key starts with `prefix` (at most `limit`).
    pub fn kv_with_prefix(&self, prefix: &str, limit: usize) -> Result<Vec<(String, String)>, CacheError> {
        let mut stmt = self.conn.prepare("SELECT key, value FROM kv WHERE substr(key, 1, length(?1)) = ?1 ORDER BY key LIMIT ?2")?;
        let rows = stmt.query_map(params![prefix, limit as i64], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Whether anything at all is cached under `scope`.
    pub fn scope_has_rows(&self, scope: &str) -> Result<bool, CacheError> {
        Ok(self.conn.query_row("SELECT EXISTS(SELECT 1 FROM messages WHERE scope = ?)", params![scope], |r| r.get::<_, i64>(0))? == 1)
    }

    // ---- structure ----

    pub fn upsert_server(&self, server_id: &str, name: &str, owner_id: &str, updated_at: i64) -> Result<(), CacheError> {
        self.conn.execute(
            "INSERT INTO servers (server_id, name, owner_id, updated_at) VALUES (?, ?, ?, ?)
             ON CONFLICT (server_id) DO UPDATE SET name = excluded.name, owner_id = excluded.owner_id, updated_at = excluded.updated_at",
            params![server_id, name, owner_id, updated_at],
        )?;
        Ok(())
    }

    pub fn upsert_channel(
        &self,
        channel_id: &str,
        server_id: &str,
        name: &str,
        kind: &str,
        position: i64,
        updated_at: i64,
    ) -> Result<(), CacheError> {
        self.conn.execute(
            "INSERT INTO channels (channel_id, server_id, name, kind, position, updated_at) VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT (channel_id) DO UPDATE SET name = excluded.name, kind = excluded.kind,
                 position = excluded.position, updated_at = excluded.updated_at",
            params![channel_id, server_id, name, kind, position, updated_at],
        )?;
        Ok(())
    }

    /// (channel_id, name, kind, position) for a server, in display order.
    pub fn channels(&self, server_id: &str) -> Result<Vec<(String, String, String, i64)>, CacheError> {
        let mut stmt = self.conn.prepare(
            "SELECT channel_id, name, kind, position FROM channels WHERE server_id = ? ORDER BY position, channel_id",
        )?;
        let rows = stmt.query_map(params![server_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    // ---- sessions (opaque engine-owned state) ----

    pub fn session_put(&self, session_id: &str, state: &[u8], updated_at: i64) -> Result<(), CacheError> {
        self.conn.execute(
            "INSERT INTO sessions (session_id, state, updated_at) VALUES (?, ?, ?)
             ON CONFLICT (session_id) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at",
            params![session_id, state, updated_at],
        )?;
        Ok(())
    }

    pub fn session_get(&self, session_id: &str) -> Result<Option<Vec<u8>>, CacheError> {
        Ok(self
            .conn
            .query_row("SELECT state FROM sessions WHERE session_id = ?", params![session_id], |r| r.get(0))
            .optional()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn msg(id: &str, scope: &str, ts: i64) -> CachedMessage {
        CachedMessage {
            message_id: id.to_string(),
            scope: scope.to_string(),
            author_id: Some("alice".to_string()),
            content: Some(format!("content-{id}")),
            reply_to_id: None,
            is_edited: false,
            is_pinned: false,
            deleted_at: None,
            created_at: ts,
            updated_at: ts,
            kind: KIND_PLAIN,
        }
    }

    /// 0.58 retention: a row's first-seen time is set once, when this device stores it (an
    /// update never moves it), rows from before the column take the time it was added, and the
    /// purge removes only rows of that scope first seen before the cutoff, plus what was sent
    /// there before then. It never touches a direct conversation.
    #[test]
    fn retention_purges_by_first_seen_only_in_channel_scopes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.db");
        let c = Cache::open(&path, &key(1)).unwrap();
        let before = now_ms();
        c.upsert_message(&msg("old", "channel:a", 1)).unwrap();
        c.upsert_message(&msg("new", "channel:a", 2)).unwrap();
        c.upsert_message(&msg("game", "aux:a", 3)).unwrap();
        c.insert_message_if_absent(&msg("dm", "dm:x", 4)).unwrap();
        c.upsert_message(&msg("other", "channel:b", 5)).unwrap();
        let seen = c.first_seen_at("channel:a", "old").unwrap();
        assert!(seen >= before && seen <= now_ms());
        // An edit (same author) keeps the first-seen time.
        c.set_first_seen_for_test("channel:a", "old", 1000);
        c.upsert_message(&CachedMessage { content: Some("edited".into()), is_edited: true, ..msg("old", "channel:a", 1) }).unwrap();
        assert_eq!(c.first_seen_at("channel:a", "old"), Some(1000));
        c.set_first_seen_for_test("aux:a", "game", 1000);
        c.set_first_seen_for_test("dm:x", "dm", 1000);
        c.set_first_seen_for_test("channel:b", "other", 1000);
        c.sent_put("ch:a:old", b"what was sent", 1000).unwrap();
        c.sent_put("ch:a:new", b"what was sent", now_ms()).unwrap();
        c.sent_put("ch:b:other", b"what was sent", 1000).unwrap();

        c.insert_core_row(&CachedMessage { kind: KIND_SYSTEM, author_id: Some(crate::SYSTEM_AUTHOR.into()), ..msg("notice", "channel:a", 1) }).unwrap();
        c.set_first_seen_for_test("channel:a", "notice", 1000);
        assert_eq!(c.purge_first_seen_before("channel:a", "ch:a:", 2000).unwrap(), ["old".to_string()]);
        assert!(c.message("channel:a", "notice").unwrap().is_some(), "the core's notices stay");
        assert!(c.message("channel:a", "old").unwrap().is_none());
        assert!(c.message("channel:a", "new").unwrap().is_some());
        assert!(c.message("channel:b", "other").unwrap().is_some(), "another channel");
        assert!(c.sent_get("ch:a:old").unwrap().is_none() && c.sent_get("ch:a:new").unwrap().is_some() && c.sent_get("ch:b:other").unwrap().is_some());
        assert_eq!(c.purge_first_seen_before("aux:a", "ch:a:", 2000).unwrap(), ["game".to_string()]);
        // Never a direct conversation, whatever is asked.
        assert!(c.purge_first_seen_before("dm:x", "ch:a:", i64::MAX).unwrap().is_empty());
        assert!(c.purge_first_seen_before("channel:b", "dm:", i64::MAX).unwrap().is_empty());
        assert!(c.message("dm:x", "dm").unwrap().is_some());

        // A file from before the column: its rows take the time it is opened with it.
        drop(c);
        let c = Cache::open(&path, &key(1)).unwrap();
        c.conn.execute_batch("UPDATE messages SET first_seen_at = NULL").unwrap();
        drop(c);
        let reopened = now_ms();
        let c = Cache::open(&path, &key(1)).unwrap();
        assert!(c.first_seen_at("channel:a", "new").unwrap() >= reopened);
    }

    /// 0.57: a transferred row never replaces anything; a row its author's own message received
    /// normally replaces it (either path), another author's never does, and a transferred
    /// tombstone stays deleted; it is never a core row; the history queries skip core rows.
    #[test]
    fn transferred_rows_give_way_to_received_ones_and_never_replace_anything() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(&dir.path().join("c.db"), &key(2)).unwrap();
        let scope = "channel:c1";
        // An existing received row is untouched by a transfer of the same id.
        c.upsert_message(&msg("m1", scope, 10)).unwrap();
        let mut copy = msg("m1", scope, 10);
        copy.content = Some("rewritten".into());
        assert!(!c.insert_transferred(&copy, None, 10, "a1").unwrap());
        assert_eq!(c.message(scope, "m1").unwrap().unwrap().content.as_deref(), Some("content-m1"));
        assert!(c.transferred_from(scope, &["m1"]).unwrap().is_empty());
        // A new transferred row is filed, marked, neutralized, and never as the system author.
        let mut dressed = msg("m2", scope, 20);
        dressed.content = Some(format!("{}{{}}", crate::SYSTEM_TAG));
        assert!(c.insert_transferred(&dressed, Some(19), 20, "a1").unwrap());
        let got = c.message(scope, "m2").unwrap().unwrap();
        assert_eq!(got.kind, KIND_PLAIN);
        assert!(!got.content.unwrap().starts_with(crate::SYSTEM_TAG));
        assert_eq!(c.transferred_from(scope, &["m2", "m1"]).unwrap().get("m2").map(String::as_str), Some("a1"));
        assert!(c.has_transferred(scope).unwrap());
        // Retention runs from when the SENDING device first had it, never later than now.
        assert_eq!(c.first_seen_at(scope, "m2"), Some(20));
        assert!(c.insert_transferred(&msg("f1", "channel:f", 1), None, i64::MAX, "a1").unwrap());
        assert!(c.first_seen_at("channel:f", "f1").unwrap() <= now_ms());
        let mut sys = msg("m3", scope, 30);
        sys.author_id = Some(crate::SYSTEM_AUTHOR.into());
        assert!(!c.insert_transferred(&sys, None, 30, "a1").unwrap());
        // Another author reusing the id takes over nothing.
        let mut hijack = msg("m2", scope, 21);
        hijack.author_id = Some("mallory".into());
        hijack.content = Some("rewritten".into());
        assert!(!c.upsert_message(&hijack).unwrap());
        assert_ne!(c.message(scope, "m2").unwrap().unwrap().content.as_deref(), Some("rewritten"));
        // Received later from its author: the received row wins, unmarked.
        let mut received = msg("m2", scope, 21);
        received.content = Some("as received".into());
        assert!(c.upsert_message(&received).unwrap());
        let got = c.message(scope, "m2").unwrap().unwrap();
        assert_eq!((got.author_id.as_deref(), got.content.as_deref()), (Some("alice"), Some("as received")));
        assert!(c.transferred_from(scope, &["m2"]).unwrap().is_empty());
        // The insert-only path (direct messages) replaces a transferred row too, nothing else.
        assert!(c.insert_transferred(&msg("d1", "dm:x", 5), None, 5, "a1").unwrap());
        let mut dm = msg("d1", "dm:x", 6);
        dm.content = Some("received dm".into());
        assert!(c.insert_message_if_absent(&dm).unwrap());
        assert_eq!(c.message("dm:x", "d1").unwrap().unwrap().content.as_deref(), Some("received dm"));
        assert!(!c.insert_message_if_absent(&msg("d1", "dm:x", 7)).unwrap(), "a received row stays");
        // On that path too: another author takes over nothing, and a tombstone stays deleted.
        assert!(c.insert_transferred(&CachedMessage { content: None, deleted_at: Some(4), ..msg("d2", "dm:x", 5) }, None, 5, "a1").unwrap());
        let mut other = msg("d2", "dm:x", 6);
        other.author_id = Some("mallory".into());
        assert!(!c.insert_message_if_absent(&other).unwrap());
        assert!(c.insert_message_if_absent(&msg("d2", "dm:x", 6)).unwrap());
        let d2 = c.message("dm:x", "d2").unwrap().unwrap();
        assert!(d2.deleted_at.is_some() && d2.content.is_none(), "a resend does not bring a deleted message back");
        // The history queries: plain rows only, by window and cursor, newest first.
        c.insert_core_row(&CachedMessage { kind: KIND_SYSTEM, ..msg("s1", scope, 25) }).unwrap();
        c.upsert_message(&msg("aux1", "aux:c1", 40)).unwrap();
        let scopes = c.history_scopes().unwrap();
        assert_eq!(scopes.iter().map(|(s, _)| s.as_str()).collect::<Vec<_>>(), vec![scope, "dm:x", "channel:f"]);
        let rows = c.history_rows(scope, 0, None, 10).unwrap();
        assert_eq!(rows.iter().map(|(m, _, _)| m.message_id.as_str()).collect::<Vec<_>>(), vec!["m2", "m1"]);
        assert_eq!(c.history_rows(scope, 15, None, 10).unwrap().len(), 1, "the window");
        assert_eq!(c.history_rows(scope, 0, Some((20, "m2")), 10).unwrap()[0].0.message_id, "m1", "the cursor");
        // Same time, ids on both sides of the cursor.
        c.upsert_message(&msg("a", "dm:y", 5)).unwrap();
        c.upsert_message(&msg("b", "dm:y", 5)).unwrap();
        assert_eq!(c.history_rows("dm:y", 0, Some((5, "b")), 10).unwrap().iter().map(|(m, _, _)| m.message_id.clone()).collect::<Vec<_>>(), vec!["a"]);
    }

    /// Engine M1: a clear removes messages from before it and nothing else — not what came
    /// after, and never the rows the core wrote about membership and security. A deletion
    /// tombstones an existing message of the author who asked (or anyone's, for the owner),
    /// never a core row, and never creates a row.
    #[test]
    fn forgetting_a_channel_touches_only_its_own_rows_and_refuses_odd_ids() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(&dir.path().join("c.db"), &[1; 32]).unwrap();
        let a = "3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b";
        // Another channel whose id shares a long prefix with a's, and unrelated keys that
        // contain a's id as a substring.
        let b = "3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5c";
        let row = |scope: String, id: &str| CachedMessage {
            message_id: id.into(),
            scope,
            author_id: Some("u".into()),
            content: Some("hi".into()),
            reply_to_id: None,
            is_edited: false,
            is_pinned: false,
            deleted_at: None,
            created_at: 1,
            updated_at: 1,
            kind: KIND_PLAIN,
        };
        for ch in [a, b] {
            c.upsert_message(&row(format!("channel:{ch}"), "m1")).unwrap();
            c.upsert_message(&row(format!("aux:{ch}"), "m2")).unwrap();
            for k in channel_kv_keys(ch) {
                c.kv_set(&k, "v").unwrap();
            }
        }
        c.upsert_message(&row("dm:x".into(), "m3")).unwrap();
        for ch in [a, b] {
            c.sent_put(&format!("ch:{ch}:m1"), b"sent", 1).unwrap();
        }
        c.sent_put("dm:m1", b"sent", 1).unwrap();
        for k in [format!("note:{a}:x"), format!("{a}suffix"), "engine-state".to_string(), format!("reactions:dm:{a}")] {
            c.kv_set(&k, "keep").unwrap();
        }
        c.forget_channel(a).unwrap();
        assert!(!c.scope_has_rows(&format!("channel:{a}")).unwrap() && !c.scope_has_rows(&format!("aux:{a}")).unwrap());
        for k in channel_kv_keys(a) {
            assert_eq!(c.kv_get(&k).unwrap(), None, "{k}");
        }
        assert_eq!(c.sent_get(&format!("ch:{a}:m1")).unwrap(), None);
        assert!(c.sent_get(&format!("ch:{b}:m1")).unwrap().is_some() && c.sent_get("dm:m1").unwrap().is_some());
        assert!(c.scope_has_rows(&format!("channel:{b}")).unwrap() && c.scope_has_rows(&format!("aux:{b}")).unwrap() && c.scope_has_rows("dm:x").unwrap());
        for k in channel_kv_keys(b) {
            assert_eq!(c.kv_get(&k).unwrap().as_deref(), Some("v"), "{k}");
        }
        for k in [format!("note:{a}:x"), format!("{a}suffix"), "engine-state".to_string(), format!("reactions:dm:{a}")] {
            assert_eq!(c.kv_get(&k).unwrap().as_deref(), Some("keep"), "{k}");
        }
        // Non-canonical ids are refused and touch nothing.
        for bad in ["", ":", "a", "channel", &b.to_uppercase(), &b.replace('-', ""), &format!("{b} "), "../x"] {
            assert!(matches!(c.forget_channel(bad), Err(CacheError::BadChannelId)), "{bad:?}");
        }
        assert!(c.scope_has_rows(&format!("channel:{b}")).unwrap());
        assert_eq!(c.kv_get("engine-state").unwrap().as_deref(), Some("keep"));
    }

    #[test]
    fn clears_spare_system_rows_and_deletions_need_the_author() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(&dir.path().join("cache.db"), &key(3)).unwrap();
        c.upsert_message(&msg("old", "channel:c", 100)).unwrap();
        c.upsert_message(&msg("new", "channel:c", 300)).unwrap();
        let notice = CachedMessage { author_id: Some(crate::SYSTEM_AUTHOR.to_string()), kind: KIND_SYSTEM, ..msg("sys:joined", "channel:c", 50) };
        assert!(c.insert_core_row(&notice).unwrap());
        assert_eq!(c.clear_scope_before("channel:c", 200).unwrap(), 1);
        let left: Vec<String> = c.messages("channel:c", i64::MAX, 10).unwrap().into_iter().map(|m| m.message_id).collect();
        assert!(left.contains(&"new".to_string()) && left.contains(&"sys:joined".to_string()) && !left.contains(&"old".to_string()), "{left:?}");

        // Someone who is not the author cannot delete alice's message; alice can; the owner can.
        assert!(!c.tombstone_message("channel:c", "new", Some("mallory"), Some("me"), 400).unwrap());
        assert_eq!(c.message("channel:c", "new").unwrap().unwrap().content.as_deref(), Some("content-new"));
        assert!(c.tombstone_message("channel:c", "new", Some("alice"), Some("me"), 400).unwrap());
        let gone = c.message("channel:c", "new").unwrap().unwrap();
        assert!(gone.content.is_none() && gone.deleted_at == Some(400));
        c.upsert_message(&msg("other", "channel:c", 500)).unwrap();
        assert!(c.tombstone_message("channel:c", "other", None, Some("me"), 600).unwrap(), "the owner's deletion");
        // Our own message, stored under the self sentinel, deleted from another of our devices.
        c.upsert_message(&CachedMessage { author_id: Some(crate::SELF_AUTHOR.to_string()), ..msg("mine", "channel:c", 700) }).unwrap();
        assert!(c.tombstone_message("channel:c", "mine", Some(crate::SELF_AUTHOR), Some("me"), 800).unwrap());
        // Never a core row, and never a row that is not there.
        assert!(!c.tombstone_message("channel:c", "sys:joined", None, Some("me"), 900).unwrap());
        assert!(!c.tombstone_message("channel:c", "never-seen", None, Some("me"), 900).unwrap());
        assert!(c.message("channel:c", "never-seen").unwrap().is_none());
    }

    #[test]
    fn roundtrip_and_persistence_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        {
            let c = Cache::open(&path, &key(7)).unwrap();
            c.kv_set("device_id", "dev-1").unwrap();
            c.upsert_message(&msg("m1", "channel:c1", 100)).unwrap();
            c.upsert_message(&msg("m2", "channel:c1", 200)).unwrap();
            c.upsert_server("s1", "My Server", "alice", 1).unwrap();
            c.upsert_channel("c1", "s1", "general", "text", 0, 1).unwrap();
            c.session_put("dr:bob:dev1", b"opaque-ratchet-state", 1).unwrap();
        }
        let c = Cache::open(&path, &key(7)).unwrap();
        assert_eq!(c.kv_get("device_id").unwrap().as_deref(), Some("dev-1"));
        let msgs = c.messages("channel:c1", i64::MAX, 10).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].message_id, "m2", "newest first");
        assert_eq!(c.latest_message_ts("channel:c1").unwrap(), 200);
        assert_eq!(c.channels("s1").unwrap()[0].1, "general");
        assert_eq!(c.session_get("dr:bob:dev1").unwrap().as_deref(), Some(&b"opaque-ratchet-state"[..]));
    }

    /// v3's chain rows go with the state in one transaction, and survive a v2 build opening the
    /// file in between (it sets the version back and leaves the table alone).
    #[test]
    fn chain_rows_are_written_with_the_state_and_survive_an_older_build() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let c = Cache::open(&path, &key(9)).unwrap();
        c.store_state("engine-state", b"s1", &[("a".into(), Some(b"1".to_vec())), ("b".into(), Some(b"2".to_vec()))]).unwrap();
        c.store_state("engine-state", b"s2", &[("a".into(), None)]).unwrap();
        assert_eq!(c.chain_rows().unwrap(), vec![("b".to_string(), b"2".to_vec())]);
        c.store_state("engine-state", b"s3", &[("*".into(), None), ("c".into(), Some(b"3".to_vec()))]).unwrap();
        assert_eq!(c.chain_rows().unwrap(), vec![("c".to_string(), b"3".to_vec())]);
        // A write that fails leaves the state and the rows as they were.
        c.conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        let reader = Cache::open(&path, &key(9)).unwrap();
        reader.conn.execute_batch("BEGIN; SELECT count(*) FROM sessions;").unwrap();
        assert!(c.store_state("engine-state", b"s4", &[("d".into(), Some(b"4".to_vec()))]).is_err());
        reader.conn.execute_batch("COMMIT").unwrap();
        assert_eq!(c.session_get("engine-state").unwrap().as_deref(), Some(&b"s3"[..]));
        assert_eq!(c.chain_rows().unwrap().len(), 1);
        drop(c);
        // A v2 build was here.
        reader.conn.pragma_update(None, "user_version", 2).unwrap();
        drop(reader);
        let c = Cache::open(&path, &key(9)).unwrap();
        assert_eq!(c.chain_rows().unwrap(), vec![("c".to_string(), b"3".to_vec())]);
        let v: i64 = c.conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(v, 3);
    }

    #[test]
    fn a_send_is_persisted_whole_or_not_at_all_and_the_sent_store_prunes() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(&dir.path().join("cache.db"), &key(8)).unwrap();
        c.persist_send("engine-state", b"ratchet-1", Some(&msg("m1", "dm:x", 10)), &[]).unwrap();
        assert_eq!(c.session_get("engine-state").unwrap().as_deref(), Some(&b"ratchet-1"[..]));
        assert_eq!(c.message("dm:x", "m1").unwrap().unwrap().content.as_deref(), Some("content-m1"));
        c.set_sent_at("dm:x", "m1", 7).unwrap();
        assert_eq!(c.sent_at("dm:x", "m1"), Some(7));
        c.delete_message("dm:x", "m1").unwrap();
        assert!(c.message("dm:x", "m1").unwrap().is_none());

        c.sent_put("dm:old", b"old", 100).unwrap();
        c.sent_put("dm:new", b"new", 900).unwrap();
        c.sent_prune(500).unwrap();
        assert_eq!((c.sent_get("dm:old").unwrap(), c.sent_get("dm:new").unwrap().as_deref()), (None, Some(&b"new"[..])));
    }

    /// A COMMIT that fails (another connection holds a read lock) leaves nothing open: no
    /// transaction, no lock on the file, and the next write goes through.
    #[test]
    fn a_failed_commit_leaves_no_transaction_and_no_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let c = Cache::open(&path, &key(8)).unwrap();
        c.persist_send("engine-state", b"ratchet-1", None, &[]).unwrap();
        c.conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        let reader = Cache::open(&path, &key(8)).unwrap();
        reader.conn.execute_batch("BEGIN; SELECT count(*) FROM sessions;").unwrap();
        assert!(c.persist_send("engine-state", b"ratchet-2", Some(&msg("m1", "dm:x", 10)), &[]).is_err(), "the reader blocks the commit");
        assert!(c.conn.is_autocommit(), "no transaction is left open");
        reader.conn.execute_batch("COMMIT").unwrap();
        // Nothing of it was kept, and another connection can write at once.
        reader.conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        assert_eq!(reader.session_get("engine-state").unwrap().as_deref(), Some(&b"ratchet-1"[..]));
        assert!(reader.message("dm:x", "m1").unwrap().is_none());
        reader.kv_set("k", "v").unwrap();
        c.persist_send("engine-state", b"ratchet-3", None, &[]).unwrap();
        assert_eq!(c.session_get("engine-state").unwrap().as_deref(), Some(&b"ratchet-3"[..]));
    }

    #[test]
    fn wrong_key_is_rejected_not_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        Cache::open(&path, &key(1)).unwrap().kv_set("secret", "value").unwrap();
        match Cache::open(&path, &key(2)) {
            Err(CacheError::BadKey) => {}
            Err(other) => panic!("expected BadKey, got {other:?}"),
            Ok(_) => panic!("wrong key must not open the cache"),
        }
        // Original key still works.
        assert_eq!(Cache::open(&path, &key(1)).unwrap().kv_get("secret").unwrap().as_deref(), Some("value"));
    }

    /// Audit M2: a cache another connection holds locked is BUSY, not "wrong key". It must not
    /// come back as `BadKey` (which sets the file aside), and it opens once the lock is gone.
    #[test]
    fn a_locked_cache_is_busy_not_a_wrong_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        Cache::open(&path, &key(3)).unwrap().kv_set("secret", "value").unwrap();
        let holder = Cache::open(&path, &key(3)).unwrap();
        holder.conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        match Cache::open(&path, &key(3)) {
            Err(CacheError::Db(e)) => assert!(
                matches!(e.sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)),
                "{e:?}"
            ),
            Err(CacheError::BadKey) => panic!("a busy cache was taken for a wrong key"),
            Err(other) => panic!("unexpected {other:?}"),
            Ok(_) => panic!("the exclusive lock should have blocked the open"),
        }
        holder.conn.execute_batch("COMMIT").unwrap();
        assert_eq!(Cache::open(&path, &key(3)).unwrap().kv_get("secret").unwrap().as_deref(), Some("value"));
    }

    #[test]
    fn file_on_disk_is_not_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let c = Cache::open(&path, &key(9)).unwrap();
        c.upsert_message(&msg("m1", "dm:x", 1)).unwrap();
        drop(c);
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(10).any(|w| w == b"content-m1"), "plaintext leaked to disk");
        assert!(!raw.starts_with(b"SQLite format 3"), "file is not encrypted");
    }

    #[test]
    fn outbox_lifecycle_and_message_pagination() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(&dir.path().join("cache.db"), &key(3)).unwrap();
        c.outbox_enqueue(&OutboxItem {
            local_id: "l1".into(),
            scope: "channel:c1".into(),
            content: "optimistic".into(),
            reply_to_id: None,
            created_at: 5,
        })
        .unwrap();
        assert_eq!(c.outbox_pending().unwrap().len(), 1);
        c.outbox_remove("l1").unwrap();
        assert!(c.outbox_pending().unwrap().is_empty());

        for i in 0..10 {
            c.upsert_message(&msg(&format!("m{i}"), "channel:c1", i)).unwrap();
        }
        let page1 = c.messages("channel:c1", i64::MAX, 4).unwrap();
        assert_eq!(page1.len(), 4);
        assert_eq!(page1[0].message_id, "m9");
        let page2 = c.messages("channel:c1", page1.last().unwrap().created_at, 4).unwrap();
        assert_eq!(page2[0].message_id, "m5");
        // Edit propagates via upsert.
        let mut edited = msg("m9", "channel:c1", 9);
        edited.content = Some("edited".into());
        edited.is_edited = true;
        c.upsert_message(&edited).unwrap();
        let top = &c.messages("channel:c1", i64::MAX, 1).unwrap()[0];
        assert_eq!(top.content.as_deref(), Some("edited"));
        assert!(top.is_edited);
    }

    fn by(id: &str, scope: &str, author: &str, text: &str) -> CachedMessage {
        CachedMessage { author_id: Some(author.into()), content: Some(text.into()), ..msg(id, scope, 1) }
    }

    fn content(c: &Cache, scope: &str, id: &str) -> Option<String> {
        c.messages(scope, i64::MAX, 100).unwrap().into_iter().find(|m| m.message_id == id).and_then(|m| m.content)
    }

    /// H2: a DM peer picks the id of a message cached in ANOTHER scope (or by another author) and
    /// sends a `Chat` with it. Before the fix `message_id` was a global key and the upsert
    /// overwrote the victim row's content.
    #[test]
    fn reused_message_id_cannot_rewrite_another_scope_or_author() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(&dir.path().join("cache.db"), &key(4)).unwrap();
        c.upsert_message(&by("m1", "channel:general", "alice", "the real announcement")).unwrap();
        c.upsert_message(&by("d1", "dm:alice-me", "alice", "alice's real dm")).unwrap();

        // Mallory (a DM peer) reuses the channel message's id in her own DM with us.
        assert!(c.insert_message_if_absent(&by("m1", "dm:mallory-me", "mallory", "forged")).unwrap());
        assert_eq!(content(&c, "channel:general", "m1").as_deref(), Some("the real announcement"));
        assert_eq!(content(&c, "dm:mallory-me", "m1").as_deref(), Some("forged"), "it lands in her own scope only");

        // Same scope, same id, different author (two members of a channel): no overwrite.
        assert!(!c.upsert_message(&by("m1", "channel:general", "mallory", "forged")).unwrap());
        assert_eq!(content(&c, "channel:general", "m1").as_deref(), Some("the real announcement"));

        // A DM is never updated in place, even by its own author replaying the id.
        assert!(!c.insert_message_if_absent(&by("d1", "dm:alice-me", "alice", "rewritten")).unwrap());
        assert_eq!(content(&c, "dm:alice-me", "d1").as_deref(), Some("alice's real dm"));

        // The author's own edit still applies.
        assert!(c.upsert_message(&by("m1", "channel:general", "alice", "edited by alice")).unwrap());
        assert_eq!(content(&c, "channel:general", "m1").as_deref(), Some("edited by alice"));
    }

    /// This account's messages are stored as `__me__` (this device) or its user id (a sibling
    /// device / a server tombstone); the two are one author.
    #[test]
    fn own_messages_match_under_either_author_form() {
        let dir = tempfile::tempdir().unwrap();
        let c = Cache::open(&dir.path().join("cache.db"), &key(5)).unwrap();
        c.upsert_message(&by("m1", "channel:c", crate::SELF_AUTHOR, "mine")).unwrap();
        let mut tomb = by("m1", "channel:c", "my-user", "");
        tomb.content = None;
        tomb.deleted_at = Some(9);
        assert!(!c.upsert_message(&tomb).unwrap(), "without knowing who we are, a different author is refused");
        assert!(c.upsert_message_as(&tomb, Some("my-user")).unwrap());
        assert!(c.messages("channel:c", i64::MAX, 1).unwrap()[0].deleted_at.is_some());
        assert!(!c.upsert_message_as(&by("m1", "channel:c", "someone-else", "x"), Some("my-user")).unwrap());
    }

    /// A build-42 cache (global `message_id` key, user_version 1) is rebuilt in place with every row
    /// intact, and the wider key then applies.
    #[test]
    fn v1_cache_migrates_to_scoped_message_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "key", format!("x'{}'", hex::encode(key(6)))).unwrap();
            conn.execute_batch(
                "CREATE TABLE messages (
                   message_id TEXT PRIMARY KEY, scope TEXT NOT NULL, author_id TEXT, content TEXT, reply_to_id TEXT,
                   is_edited INTEGER NOT NULL DEFAULT 0, is_pinned INTEGER NOT NULL DEFAULT 0, deleted_at INTEGER,
                   created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
                 CREATE INDEX idx_messages_scope ON messages(scope, created_at);
                 INSERT INTO messages VALUES ('m1','channel:c','alice','one','r0',1,0,NULL,10,11);
                 INSERT INTO messages VALUES ('m2','dm:d','bob',NULL,NULL,0,0,20,20,20);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        for _ in 0..2 {
            // Twice: the migration must not run (or fail) again on the next launch.
            let c = Cache::open(&path, &key(6)).unwrap();
            let m1 = &c.messages("channel:c", i64::MAX, 10).unwrap()[0];
            assert_eq!((m1.content.as_deref(), m1.reply_to_id.as_deref(), m1.is_edited, m1.updated_at), (Some("one"), Some("r0"), true, 11));
            assert_eq!(c.messages("dm:d", i64::MAX, 10).unwrap()[0].deleted_at, Some(20));
        }
        let c = Cache::open(&path, &key(6)).unwrap();
        assert!(c.insert_message_if_absent(&by("m1", "dm:other", "mallory", "forged")).unwrap());
        assert_eq!(content(&c, "channel:c", "m1").as_deref(), Some("one"));
    }
}
