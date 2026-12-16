//! 0.58: threads (docs/THREADS-PINS-REPLIES.md "Threads"). The FFI surface added here is
//! documented in `docs/FFI-CHANGES.md` ("0.58").
//!
//! A thread reply is an ordinary channel message (its `reply_to` is the root or a message inside
//! the thread) whose trailer carries `t: <root id>`. Nothing about it is new on the wire or to
//! the host: the trailer is inside the sender-key ciphertext. Whether `t` counts is decided here,
//! against what this device holds ([`SkwodClient::resolve_thread_roots`]): the root must be a
//! message of the same channel and not itself a thread reply (one level). Otherwise the message
//! shows as an ordinary reply, as it does in older apps.
//!
//! **Who is notified** is decided on the device, by [`SkwodClient::followed_threads`]: the
//! threads this account started, wrote in, or chose to follow ("Follow"), minus the ones it
//! chose to unfollow. Follow flags and read markers are local only.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::trailer::{self, MessageTrailer};
use crate::{CoreError, Message, SkwodClient, SELF_AUTHOR};

/// Newest messages of a channel scanned for its threads.
const THREAD_SCAN: usize = 5000;
/// Follow flags / read markers kept per channel, at most.
const MAX_THREAD_MARKS: usize = 2000;
/// Repliers named per thread summary, at most.
const MAX_LAST_REPLIERS: usize = 3;
const FOLLOW_PREFIX: &str = "thread-follow:";
const READ_PREFIX: &str = "thread-read:";

/// One thread of a channel, from the replies this device holds.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ThreadSummary {
    pub root_id: String,
    pub reply_count: u32,
    /// The newest reply's time (host clock).
    pub last_reply_at: i64,
    /// The authors of the newest replies, newest first, each once (`__me__` for this account).
    pub last_repliers: Vec<String>,
    /// This account is notified of new replies ([`SkwodClient::followed_threads`]).
    pub following: bool,
    /// Replies from others since this device last marked the thread read.
    pub unread: u32,
}

/// Does `text` end in a trailer of ours whose payload starts `M1` (the mentions trailer, which
/// also carries `t`)? Other trailers (the link preview's `P1`) can stand after it.
fn ends_in_m1(text: &str) -> bool {
    let Some(sep) = text.rfind('\u{2063}') else { return false };
    let tail: Vec<u32> = text[sep + '\u{2063}'.len_utf8()..].chars().map(|c| c as u32).collect();
    tail.len() >= 2 && tail.iter().all(|c| (0xE0020..=0xE007E).contains(c)) && tail[0] == 0xE0000 + u32::from(b'M') && tail[1] == 0xE0000 + u32::from(b'1')
}

/// The trailer's `t` of a message text, if it has one of the right shape. Trailers stack (the
/// link preview's comes after the mentions one), so up to three are looked through, newest
/// first.
fn claimed_root(text: Option<&str>) -> Option<String> {
    let mut text = text?.to_string();
    for _ in 0..3 {
        if !text.contains('\u{2063}') {
            return None;
        }
        let d = trailer::decode(&text);
        if d.thread_root.is_some() {
            return d.thread_root;
        }
        if d.visible == text {
            return None;
        }
        text = d.visible;
    }
    None
}

/// `new_text` with `original`'s thread root kept: an edit (whatever app made it) stays in its
/// thread. A new text that names a root of its own is left as it is. When the new text ends in
/// a mentions trailer, `t` joins it; otherwise a trailer carrying only `t` is added after the
/// whole text, so any other trailer (a link preview) is kept as it was.
pub(crate) fn keep_thread_root(original: Option<&str>, new_text: String) -> String {
    let Some(root) = claimed_root(original) else { return new_text };
    if claimed_root(Some(&new_text)).is_some() {
        return new_text;
    }
    if ends_in_m1(&new_text) {
        let decoded = trailer::decode(&new_text);
        return trailer::encode(&decoded.visible, &MessageTrailer { thread_root: Some(root), ..decoded.clone() });
    }
    let only_t = trailer::encode("", &MessageTrailer { thread_root: Some(root), ..Default::default() });
    format!("{new_text}{only_t}")
}

fn shaped_root(root_id: &str) -> bool {
    !root_id.is_empty() && root_id.len() <= trailer::MAX_REF_ID && root_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn mine(m: &Message) -> bool {
    m.author_id.as_deref() == Some(SELF_AUTHOR)
}

impl SkwodClient {
    /// Fill in `thread_root` for the rows of a channel `scope` (newest first or any order): a
    /// claimed root counts only if this device holds that message in the same scope and it is
    /// not a thread reply itself.
    pub(crate) fn resolve_thread_roots(&self, scope: &str, rows: &mut [Message]) {
        let claims: Vec<(usize, String)> = rows.iter().enumerate().filter(|(_, m)| !m.is_system).filter_map(|(i, m)| claimed_root(m.content.as_deref()).map(|r| (i, r))).collect();
        if claims.is_empty() {
            return;
        }
        let in_page: HashMap<&str, &Message> = rows.iter().map(|m| (m.message_id.as_str(), m)).collect();
        let mut verdict: HashMap<String, bool> = HashMap::new();
        for (_, root) in &claims {
            if verdict.contains_key(root) {
                continue;
            }
            let ok = match in_page.get(root.as_str()) {
                Some(r) => !r.is_system && claimed_root(r.content.as_deref()).is_none(),
                None => self
                    .with_cache(|c| c.message(scope, root).ok().flatten())
                    .flatten()
                    .is_some_and(|r| r.kind != skwod_sync::cache::KIND_SYSTEM && claimed_root(r.content.as_deref()).is_none()),
            };
            verdict.insert(root.clone(), ok);
        }
        for (i, root) in claims {
            if rows[i].message_id != root && verdict.get(&root).copied().unwrap_or(false) {
                rows[i].thread_root = Some(root);
            }
        }
    }

    fn follow_flags(&self, channel_id: &str) -> BTreeMap<String, bool> {
        self.kv(&format!("{FOLLOW_PREFIX}{channel_id}")).and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default()
    }

    fn read_marks(&self, channel_id: &str) -> BTreeMap<String, i64> {
        self.kv(&format!("{READ_PREFIX}{channel_id}")).and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default()
    }

    /// Store a per-channel map (bounded: the lowest keys go first).
    fn put_marks(&self, key: String, mut marks: BTreeMap<String, serde_json::Value>) -> Result<(), CoreError> {
        while marks.len() > MAX_THREAD_MARKS {
            marks.pop_first();
        }
        let json = serde_json::Value::Object(marks.into_iter().collect()).to_string();
        self.with_cache(|c| c.kv_set(&key, &json))
            .ok_or(CoreError::Invalid { detail: "no cache attached".into() })?
            .map_err(|e| CoreError::Invalid { detail: e.to_string() })
    }

    /// The newest [`THREAD_SCAN`] rows of a channel, oldest first, roots resolved — with text
    /// only where a trailer is (`Cache::thread_rows`), so the scan stays small even in the
    /// notification extension. The same filters as history: nothing by someone blocked, and
    /// this account's rows authored `__me__`.
    fn channel_rows(&self, channel_id: &str) -> Vec<Message> {
        let scope = format!("channel:{channel_id}");
        let Some(rows) = self.with_cache(|c| c.thread_rows(&scope, THREAD_SCAN).unwrap_or_default()) else { return Vec::new() };
        let blocked = self.blocked.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let me = self.self_user.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut out: Vec<Message> = rows
            .into_iter()
            .filter(|m| m.author_id.as_ref().is_none_or(|a| !blocked.contains(a)))
            .map(|mut m| {
                if m.author_id.is_some() && m.author_id == me {
                    m.author_id = Some(SELF_AUTHOR.to_string());
                }
                Message::from(m)
            })
            .collect();
        self.resolve_thread_roots(&scope, &mut out);
        out.reverse();
        out
    }

    /// The followed set over `rows` (oldest first, roots resolved).
    fn followed_in(&self, channel_id: &str, rows: &[Message]) -> HashSet<String> {
        let flags = self.follow_flags(channel_id);
        let roots: HashSet<&str> = rows.iter().filter_map(|m| m.thread_root.as_deref()).collect();
        let mut out: HashSet<String> = HashSet::new();
        for m in rows {
            // Started it (a root this device holds that has replies), or wrote in it.
            if mine(m) && roots.contains(m.message_id.as_str()) {
                out.insert(m.message_id.clone());
            }
            if let (true, Some(root)) = (mine(m), m.thread_root.as_ref()) {
                out.insert(root.clone());
            }
        }
        for (root, follow) in flags {
            if follow {
                out.insert(root);
            } else {
                out.remove(&root);
            }
        }
        out
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SkwodClient {
    /// The threads of a channel, from the newest messages this device holds: each root with
    /// its reply count, newest reply, last repliers, whether this account follows it and how
    /// many replies from others came since it was last marked read. Newest activity first.
    pub async fn thread_summary(&self, channel_id: String) -> Vec<ThreadSummary> {
        let rows = self.channel_rows(&channel_id);
        let followed = self.followed_in(&channel_id, &rows);
        let read = self.read_marks(&channel_id);
        let mut by_root: BTreeMap<String, ThreadSummary> = BTreeMap::new();
        // Oldest first: each reply moves its thread's newest reply forward.
        for m in &rows {
            let Some(root) = m.thread_root.as_ref() else { continue };
            let s = by_root.entry(root.clone()).or_insert_with(|| ThreadSummary {
                root_id: root.clone(),
                reply_count: 0,
                last_reply_at: 0,
                last_repliers: Vec::new(),
                following: followed.contains(root),
                unread: 0,
            });
            if m.is_deleted {
                continue;
            }
            s.reply_count += 1;
            s.last_reply_at = s.last_reply_at.max(m.created_at);
            if let Some(author) = &m.author_id {
                s.last_repliers.retain(|a| a != author);
                s.last_repliers.insert(0, author.clone());
                s.last_repliers.truncate(MAX_LAST_REPLIERS);
            }
            if !mine(m) && m.created_at > read.get(root).copied().unwrap_or(0) {
                s.unread += 1;
            }
        }
        let mut out: Vec<ThreadSummary> = by_root.into_values().filter(|s| s.reply_count > 0).collect();
        out.sort_by(|a, b| b.last_reply_at.cmp(&a.last_reply_at).then_with(|| a.root_id.cmp(&b.root_id)));
        out
    }

    /// A thread, oldest first: its root (when this device holds it) and then its replies.
    pub async fn thread_messages(&self, channel_id: String, root_id: String) -> Vec<Message> {
        let ids: HashSet<String> =
            self.channel_rows(&channel_id).into_iter().filter(|m| m.thread_root.as_deref() == Some(root_id.as_str())).map(|m| m.message_id).collect();
        let scope = format!("channel:{channel_id}");
        // The full rows (texts included), through the history reader's filters.
        let full = |id: &str| -> Option<Message> {
            let row = self.with_cache(|c| c.message(&scope, id).ok().flatten()).flatten()?;
            let mut m = Message::from(row);
            if m.author_id.as_ref().is_some_and(|a| self.blocked.lock().unwrap_or_else(|e| e.into_inner()).contains(a)) {
                return None;
            }
            if m.author_id.is_some() && m.author_id == *self.self_user.lock().unwrap_or_else(|e| e.into_inner()) {
                m.author_id = Some(SELF_AUTHOR.to_string());
            }
            Some(m)
        };
        let mut replies: Vec<Message> = ids.iter().filter_map(|id| full(id)).collect();
        for m in &mut replies {
            m.thread_root = Some(root_id.clone());
        }
        replies.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.message_id.cmp(&b.message_id)));
        full(&root_id).into_iter().chain(replies).collect()
    }

    /// The thread roots of a channel whose new replies notify this account: the threads it
    /// started or wrote in, and the ones it chose to follow, minus the ones it chose to unfollow.
    /// A thread reply notifies only when its `thread_root` is in this set, or it mentions this
    /// account (the app's mention rule). The same set decides whether a thread's replies count
    /// toward the channel's unread number.
    pub async fn followed_threads(&self, channel_id: String) -> Vec<String> {
        let rows = self.channel_rows(&channel_id);
        let mut v: Vec<String> = self.followed_in(&channel_id, &rows).into_iter().collect();
        v.sort();
        v
    }

    /// "Follow" / "Unfollow" a thread on this device (never sent anywhere). It overrides the
    /// automatic rule (started it, wrote in it) for that thread.
    pub async fn set_thread_follow(&self, channel_id: String, root_id: String, follow: bool) -> Result<(), CoreError> {
        if !skwod_sync::cache::canonical_channel_id(&channel_id) || !shaped_root(&root_id) {
            return Err(CoreError::Invalid { detail: "not a thread".into() });
        }
        let mut flags = self.follow_flags(&channel_id);
        flags.insert(root_id, follow);
        self.put_marks(format!("{FOLLOW_PREFIX}{channel_id}"), flags.into_iter().map(|(k, v)| (k, v.into())).collect())
    }

    /// Mark a thread read up to `read_at` (host time of the newest reply shown; never moved
    /// back). Local only.
    pub async fn mark_thread_read(&self, channel_id: String, root_id: String, read_at: i64) -> Result<(), CoreError> {
        if !skwod_sync::cache::canonical_channel_id(&channel_id) || !shaped_root(&root_id) {
            return Err(CoreError::Invalid { detail: "not a thread".into() });
        }
        let mut marks = self.read_marks(&channel_id);
        let at = marks.entry(root_id).or_insert(0);
        *at = (*at).max(read_at);
        self.put_marks(format!("{READ_PREFIX}{channel_id}"), marks.into_iter().map(|(k, v)| (k, v.into())).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_edit_keeps_its_thread() {
        let root = "3f2b8c1e-9a4d-4e6f-8b7a-0c1d2e3f4a5b";
        let original = trailer::encode("first", &MessageTrailer { thread_root: Some(root.into()), ..Default::default() });
        let edited = keep_thread_root(Some(&original), "second".into());
        assert_eq!(trailer::decode(&edited).thread_root.as_deref(), Some(root));
        assert_eq!(trailer::decode(&edited).visible, "second");
        // Mentions in the new text stay with it.
        let with_mention = trailer::encode("@ab", &MessageTrailer { mentions: vec![trailer::TrailerMention { user_id: "u".into(), start: 0, length: 3 }], ..Default::default() });
        let d = trailer::decode(&keep_thread_root(Some(&original), with_mention));
        assert_eq!((d.mentions.len(), d.thread_root.as_deref()), (1, Some(root)));
        // A link preview's trailer (`P1`) is kept whole; `t` goes after it.
        let tag = |a: &str| a.chars().map(|c| char::from_u32(0xE0000 + c as u32).unwrap()).collect::<String>();
        let with_preview = format!("look\u{2063}{}", tag("P1{\"u\":\"https://example.org\"}"));
        let kept = keep_thread_root(Some(&original), with_preview.clone());
        assert!(kept.starts_with(&with_preview));
        assert_eq!(claimed_root(Some(&kept)).as_deref(), Some(root));
        // And a thread reply whose preview came after its `t` is still one.
        let t_then_preview = format!("{original}\u{2063}{}", tag("P1{}"));
        assert_eq!(claimed_root(Some(&t_then_preview)).as_deref(), Some(root));
        // Not a thread reply: untouched.
        assert_eq!(keep_thread_root(Some("plain"), "new".into()), "new");
        assert_eq!(keep_thread_root(None, "new".into()), "new");
    }
}
