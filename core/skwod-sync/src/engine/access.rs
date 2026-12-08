//! Who can access a channel (next version): the channel's permission overrides read as one of
//! "everyone" / "only selected roles and people" / "custom", and the overrides that turn a
//! channel into one or the other.
//!
//! The host decides who may read with these overrides (`effective_permissions`), and the core
//! hands a channel's sender key to exactly the readers the host lists (`SECURITY.md` → "Who holds
//! a channel's key"). So this is the switch that makes a channel private, and the mapping lives
//! here, once, for every app:
//!
//! - **Selected** denies Read Messages to @everyone (for a voice channel Connect as well) and
//!   allows Read, Send, Add Reactions and Attach Files (and Connect) to each chosen role and
//!   member. It never leaves an explicit Send allow on @everyone, nor on anyone not chosen: an
//!   explicit Send allow on a channel lets a member who may not read it ask for its readers'
//!   devices (the send-only "drop box"), which is not what "private" means.
//! - **Everyone** removes the Read (and Connect) bits from every override on the channel.
//! - Anything else the overrides say is **Custom**: shown as such, and only replaced by an
//!   explicit choice.
//!
//! Only the access bits are touched; whatever else an override says is kept. Writes are ordered
//! so that a failure part-way leaves the channel more closed, never more open.

use super::{enc, Engine, EngineError, MAX_SERVER_ARRAY};

pub const SEND_MESSAGES: i64 = 64;
pub const READ_MESSAGES: i64 = 128;
pub const ATTACH_FILES: i64 = 256;
pub const ADD_REACTIONS: i64 = 512;
pub const CONNECT_VOICE: i64 = 2048;

/// One permission override on a channel: on a role (`role_id`) or a member (`user_id`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelOverride {
    pub role_id: Option<String>,
    pub user_id: Option<String>,
    pub allow: i64,
    pub deny: i64,
}

impl ChannelOverride {
    fn same_target(&self, other: &ChannelOverride) -> bool {
        self.role_id == other.role_id && self.user_id == other.user_id
    }
}

/// What kind of channel the access is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessKind {
    Text,
    Voice,
}

impl AccessKind {
    /// From the channel listing's `type`.
    pub fn from_type(kind: &str) -> Self {
        if kind == "voice" {
            Self::Voice
        } else {
            Self::Text
        }
    }

    /// The bits that decide whether someone is in: Read, and for a voice channel Connect.
    pub fn gate(self) -> i64 {
        match self {
            Self::Text => READ_MESSAGES,
            Self::Voice => READ_MESSAGES | CONNECT_VOICE,
        }
    }

    /// What a chosen role or member is allowed: what @everyone gets by default in a channel.
    pub fn grant(self) -> i64 {
        self.gate() | SEND_MESSAGES | ADD_REACTIONS | ATTACH_FILES
    }
}

/// Who can access a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelAccessMode {
    /// Every member of the skwod (no override keeps anyone out).
    Everyone,
    /// Only these roles and members (plus the owner and administrators, whom overrides never
    /// apply to). Sorted, without duplicates.
    Selected { role_ids: Vec<String>, user_ids: Vec<String> },
    /// The overrides say something else (set by hand, or by another tool).
    Custom,
}

/// Read the channel's overrides as a mode. `everyone_role` is the skwod's default role.
pub fn read_access(overrides: &[ChannelOverride], everyone_role: &str, kind: AccessKind) -> ChannelAccessMode {
    let gate = kind.gate();
    let is_everyone = |o: &ChannelOverride| o.role_id.as_deref() == Some(everyone_role);
    let (allow, deny) = overrides.iter().find(|o| is_everyone(o)).map_or((0, 0), |o| (o.allow, o.deny));
    let removed = deny & !allow & gate;
    let others = overrides.iter().filter(|o| !is_everyone(o));
    if removed == 0 {
        // Open to everyone, unless someone in particular is kept out.
        if others.clone().any(|o| o.deny & !o.allow & gate != 0) {
            return ChannelAccessMode::Custom;
        }
        return ChannelAccessMode::Everyone;
    }
    if removed != gate || allow & (gate | SEND_MESSAGES) != 0 {
        // Half closed (a voice channel anyone may still join), or a drop box.
        return ChannelAccessMode::Custom;
    }
    let mut role_ids = Vec::new();
    let mut user_ids = Vec::new();
    for o in others {
        // Kept out (Read denied) but not denied Send: if a role of theirs allows Send here, the
        // host's drop-box rule hands them the readers list. Not something this setting makes.
        if o.deny & !o.allow & gate != 0 && o.deny & SEND_MESSAGES == 0 {
            return ChannelAccessMode::Custom;
        }
        let lets_in = o.allow & gate;
        if lets_in == gate && o.deny & gate == 0 {
            match (&o.role_id, &o.user_id) {
                (Some(r), None) => role_ids.push(r.clone()),
                (None, Some(u)) => user_ids.push(u.clone()),
                _ => return ChannelAccessMode::Custom,
            }
        } else if lets_in != 0 || o.allow & SEND_MESSAGES != 0 {
            // Partly let in, or allowed to send without reading.
            return ChannelAccessMode::Custom;
        }
    }
    role_ids.sort();
    role_ids.dedup();
    user_ids.sort();
    user_ids.dedup();
    ChannelAccessMode::Selected { role_ids, user_ids }
}

/// The overrides to write, in order, to make the channel `target`. Only changed ones are
/// listed; one that ends up allowing and denying nothing is written as `0/0` (the host removes
/// it). `Custom` is not a target.
pub fn plan_access(
    overrides: &[ChannelOverride],
    everyone_role: &str,
    kind: AccessKind,
    target: &ChannelAccessMode,
) -> Result<Vec<ChannelOverride>, EngineError> {
    let gate = kind.gate();
    let grant = kind.grant();
    let everyone = ChannelOverride { role_id: Some(everyone_role.to_string()), user_id: None, allow: 0, deny: 0 };
    let current = |t: &ChannelOverride| overrides.iter().find(|o| o.same_target(t)).cloned().unwrap_or_else(|| t.clone());
    let others: Vec<ChannelOverride> = overrides.iter().filter(|o| !o.same_target(&everyone)).cloned().collect();
    let mut writes = Vec::new();
    let mut write = |before: &ChannelOverride, allow: i64, deny: i64| {
        if before.allow != allow || before.deny != deny {
            writes.push(ChannelOverride { allow, deny, ..before.clone() });
        }
    };
    match target {
        ChannelAccessMode::Custom => return Err(EngineError::Protocol("custom access is not something to set")),
        ChannelAccessMode::Everyone => {
            // Opening: everyone else first, @everyone last.
            for o in &others {
                // Someone kept out gets all the way back in: the Send denial that went with
                // their Read denial (see Selected) goes too.
                let kept_out = o.deny & gate != 0;
                let deny = if kept_out { o.deny & !(gate | SEND_MESSAGES) } else { o.deny & !gate };
                write(o, o.allow & !gate, deny);
            }
            let e = current(&everyone);
            write(&e, e.allow & !(gate | SEND_MESSAGES), e.deny & !gate);
        }
        ChannelAccessMode::Selected { role_ids, user_ids } => {
            let chosen: Vec<ChannelOverride> = role_ids
                .iter()
                .filter(|r| r.as_str() != everyone_role && !r.is_empty())
                .map(|r| ChannelOverride { role_id: Some(r.clone()), user_id: None, allow: 0, deny: 0 })
                .chain(user_ids.iter().filter(|u| !u.is_empty()).map(|u| ChannelOverride { role_id: None, user_id: Some(u.clone()), allow: 0, deny: 0 }))
                .fold(Vec::new(), |mut v: Vec<ChannelOverride>, t| {
                    if !v.iter().any(|x| x.same_target(&t)) {
                        v.push(t);
                    }
                    v
                });
            if chosen.len() > MAX_SERVER_ARRAY {
                return Err(EngineError::Protocol("too many roles and people"));
            }
            // Closing: @everyone first, then whoever is no longer chosen, then the chosen.
            let e = current(&everyone);
            write(&e, e.allow & !(gate | SEND_MESSAGES), e.deny | gate);
            // Anyone not chosen whose override keeps them out (Read denied — a member kept out
            // although a chosen role of theirs lets in) is denied Send as well. Otherwise the
            // chosen role's explicit Send allow would make them a drop-box sender, whom the host
            // shows the readers' devices.
            for o in others.iter().filter(|o| !chosen.iter().any(|c| c.same_target(o))) {
                let deny = if o.deny & gate != 0 { o.deny | SEND_MESSAGES } else { o.deny };
                write(o, o.allow & !grant, deny);
            }
            for c in &chosen {
                let o = current(c);
                write(&o, o.allow | grant, o.deny & !grant);
            }
        }
    }
    Ok(writes)
}

/// The most overrides a channel may carry (the host refuses more: `MAX_CHANNEL_OVERRIDES`).
pub const MAX_CHANNEL_OVERRIDES: usize = MAX_SERVER_ARRAY;

/// The whole list, or an error. Never a partial view: access is planned from it, and a list cut
/// short (or with an entry left out) could hide the override that keeps someone out.
fn parse_overrides(v: &serde_json::Value) -> Result<Vec<ChannelOverride>, EngineError> {
    let arr = v.as_array().ok_or(EngineError::Protocol("no overrides list"))?;
    if arr.len() > MAX_CHANNEL_OVERRIDES {
        return Err(EngineError::Protocol("more overrides on the channel than a host may hold"));
    }
    arr.iter().map(|o| parse_override(o).ok_or(EngineError::Protocol("malformed override"))).collect()
}

fn parse_override(v: &serde_json::Value) -> Option<ChannelOverride> {
    let role_id = v["role_id"].as_str().map(str::to_string);
    let user_id = v["user_id"].as_str().map(str::to_string);
    if role_id.is_some() == user_id.is_some() {
        return None;
    }
    Some(ChannelOverride { role_id, user_id, allow: v["allow"].as_i64()?, deny: v["deny"].as_i64()? })
}

impl Engine {
    /// The overrides on a channel (`GET /api/channels/:id/overrides`; the owner and
    /// administrators, else the host answers 403).
    pub async fn channel_overrides(&self, channel_id: &str) -> Result<Vec<ChannelOverride>, EngineError> {
        let resp = self.api.get(&format!("/api/channels/{}/overrides", enc(channel_id))).await?;
        if resp["channel_id"].as_str() != Some(channel_id) {
            return Err(EngineError::Protocol("overrides for another channel"));
        }
        parse_overrides(&resp["overrides"])
    }

    /// The skwod's default (@everyone) role and the channel's kind.
    async fn access_context(&mut self, channel_id: &str) -> Result<(String, AccessKind), EngineError> {
        let server_id = self.channel_server(channel_id).await?;
        let everyone = self
            .list_roles(&server_id)
            .await?
            .into_iter()
            .find(|r| r.is_default)
            .map(|r| r.role_id)
            .ok_or(EngineError::Protocol("no default role"))?;
        let resp = self.api.get(&format!("/api/servers/{}/channels", enc(&server_id))).await?;
        let kind = resp["channels"]
            .as_array()
            .into_iter()
            .flatten()
            .take(MAX_SERVER_ARRAY)
            .find(|c| c["channel_id"].as_str() == Some(channel_id))
            .map(|c| AccessKind::from_type(c["type"].as_str().unwrap_or("text")))
            .ok_or(EngineError::Protocol("unknown channel"))?;
        Ok((everyone, kind))
    }

    /// Set one override, as given. Refuses an explicit Send allow on the default role: that
    /// would let every member who may not read the channel ask for its readers.
    pub async fn set_channel_override(&mut self, channel_id: &str, role_id: Option<&str>, user_id: Option<&str>, allow: i64, deny: i64) -> Result<(), EngineError> {
        if role_id.is_some() == user_id.is_some() {
            return Err(EngineError::Protocol("exactly one of role or member"));
        }
        if let Some(role) = role_id {
            if allow & SEND_MESSAGES != 0 {
                let (everyone, _) = self.access_context(channel_id).await?;
                if role == everyone {
                    return Err(EngineError::Protocol("Send is never allowed to @everyone by an override"));
                }
            }
        }
        self.put_override(channel_id, &ChannelOverride { role_id: role_id.map(str::to_string), user_id: user_id.map(str::to_string), allow, deny }).await
    }

    async fn put_override(&self, channel_id: &str, o: &ChannelOverride) -> Result<(), EngineError> {
        let mut body = serde_json::json!({ "allow": o.allow, "deny": o.deny });
        match (&o.role_id, &o.user_id) {
            (Some(r), None) => body["role_id"] = serde_json::json!(r),
            (None, Some(u)) => body["user_id"] = serde_json::json!(u),
            _ => return Err(EngineError::Protocol("exactly one of role or member")),
        }
        self.api.put(&format!("/api/channels/{}/overrides", enc(channel_id)), body).await?;
        Ok(())
    }

    /// Who can access the channel, read from its overrides, and whether it is a voice channel.
    pub async fn channel_access(&mut self, channel_id: &str) -> Result<(ChannelAccessMode, AccessKind), EngineError> {
        let (everyone, kind) = self.access_context(channel_id).await?;
        let overrides = self.channel_overrides(channel_id).await?;
        Ok((read_access(&overrides, &everyone, kind), kind))
    }

    /// Make the channel open to everyone or to the selected roles and members only. Reads the
    /// overrides fresh and writes only what changes (see the module notes). Readers who lose
    /// access get nothing new: each send re-reads the readers and rotates the key.
    pub async fn set_channel_access(&mut self, channel_id: &str, target: &ChannelAccessMode) -> Result<(), EngineError> {
        let (everyone, kind) = self.access_context(channel_id).await?;
        let overrides = self.channel_overrides(channel_id).await?;
        for o in plan_access(&overrides, &everyone, kind, target)? {
            self.put_override(channel_id, &o).await?;
        }
        Ok(())
    }

    /// The channels of `server_id` closed to @everyone (the listing's `restricted`, absent from
    /// older hosts), among those this device may read and places under that server.
    pub async fn restricted_channels(&mut self, server_id: &str) -> Result<Vec<String>, EngineError> {
        let resp = self.api.get(&format!("/api/servers/{}/channels", enc(server_id))).await?;
        let mut out = Vec::new();
        for c in resp["channels"].as_array().into_iter().flatten().take(MAX_SERVER_ARRAY) {
            let Some(id) = c["channel_id"].as_str() else { continue };
            if c["restricted"].as_bool() == Some(true) && super::listed_readable(c) && self.bind_channel(id, server_id) {
                out.push(id.to_string());
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const E: &str = "everyone";

    fn role(id: &str, allow: i64, deny: i64) -> ChannelOverride {
        ChannelOverride { role_id: Some(id.into()), user_id: None, allow, deny }
    }
    fn user(id: &str, allow: i64, deny: i64) -> ChannelOverride {
        ChannelOverride { role_id: None, user_id: Some(id.into()), allow, deny }
    }
    fn selected(roles: &[&str], users: &[&str]) -> ChannelAccessMode {
        ChannelAccessMode::Selected { role_ids: roles.iter().map(|s| s.to_string()).collect(), user_ids: users.iter().map(|s| s.to_string()).collect() }
    }
    /// Apply writes the way the host stores them (replace, 0/0 removes).
    fn apply(mut overrides: Vec<ChannelOverride>, writes: &[ChannelOverride]) -> Vec<ChannelOverride> {
        for w in writes {
            overrides.retain(|o| !o.same_target(w));
            if w.allow != 0 || w.deny != 0 {
                overrides.push(w.clone());
            }
        }
        overrides
    }
    fn plan(o: &[ChannelOverride], kind: AccessKind, t: &ChannelAccessMode) -> Vec<ChannelOverride> {
        plan_access(o, E, kind, t).unwrap()
    }

    #[test]
    fn no_overrides_is_everyone() {
        assert_eq!(read_access(&[], E, AccessKind::Text), ChannelAccessMode::Everyone);
        assert_eq!(read_access(&[], E, AccessKind::Voice), ChannelAccessMode::Everyone);
        // Overrides that keep nobody out (a read-only channel) are still everyone.
        assert_eq!(read_access(&[role(E, 0, SEND_MESSAGES), role("mods", SEND_MESSAGES, 0)], E, AccessKind::Text), ChannelAccessMode::Everyone);
    }

    #[test]
    fn text_selected_denies_read_to_everyone_and_grants_the_chosen() {
        let writes = plan(&[], AccessKind::Text, &selected(&["mods"], &["bob"]));
        assert_eq!(writes[0], role(E, 0, READ_MESSAGES), "@everyone is closed first");
        let grant = READ_MESSAGES | SEND_MESSAGES | ADD_REACTIONS | ATTACH_FILES;
        assert!(writes.contains(&role("mods", grant, 0)));
        assert!(writes.contains(&user("bob", grant, 0)));
        assert!(writes.iter().all(|w| w.allow & CONNECT_VOICE == 0), "Connect is for voice channels");
        let after = apply(vec![], &writes);
        assert_eq!(read_access(&after, E, AccessKind::Text), selected(&["mods"], &["bob"]));
    }

    #[test]
    fn voice_selected_also_closes_connect() {
        let writes = plan(&[], AccessKind::Voice, &selected(&[], &["bob"]));
        assert_eq!(writes[0], role(E, 0, READ_MESSAGES | CONNECT_VOICE));
        let w = writes.iter().find(|w| w.user_id.as_deref() == Some("bob")).unwrap();
        assert_eq!(w.allow & (READ_MESSAGES | CONNECT_VOICE), READ_MESSAGES | CONNECT_VOICE);
        let after = apply(vec![], &writes);
        assert_eq!(read_access(&after, E, AccessKind::Voice), selected(&[], &["bob"]));
        // A voice channel that only denies Read (anyone may still join the call) is not private.
        assert_eq!(read_access(&[role(E, 0, READ_MESSAGES)], E, AccessKind::Voice), ChannelAccessMode::Custom);
    }

    /// The rule that keeps a private channel from becoming a drop box: no plan ever leaves an
    /// explicit Send allow on @everyone, or on a role or member who is not chosen — whatever the
    /// overrides said before.
    #[test]
    fn never_a_send_allow_on_everyone_or_the_unchosen() {
        let starts = [
            vec![],
            vec![role(E, SEND_MESSAGES | READ_MESSAGES, 0)],
            vec![role(E, SEND_MESSAGES, READ_MESSAGES), role("old", SEND_MESSAGES, 0), user("carol", SEND_MESSAGES | READ_MESSAGES, 0)],
            vec![role(E, SEND_MESSAGES | CONNECT_VOICE, 0), user("dave", SEND_MESSAGES, READ_MESSAGES)],
        ];
        for kind in [AccessKind::Text, AccessKind::Voice] {
            for start in &starts {
                for target in [ChannelAccessMode::Everyone, selected(&["mods"], &["bob"]), selected(&[], &[])] {
                    let writes = plan(start, kind, &target);
                    let after = apply(start.clone(), &writes);
                    let e = after.iter().find(|o| o.role_id.as_deref() == Some(E));
                    assert!(e.is_none_or(|e| e.allow & SEND_MESSAGES == 0), "{kind:?} {start:?} -> {target:?}: {after:?}");
                    for w in &writes {
                        if w.role_id.as_deref() == Some(E) {
                            assert_eq!(w.allow & SEND_MESSAGES, 0, "a write allowed Send to @everyone");
                        }
                    }
                    if let ChannelAccessMode::Selected { role_ids, user_ids } = &target {
                        for o in &after {
                            let chosen = o.role_id.as_ref().is_some_and(|r| role_ids.contains(r)) || o.user_id.as_ref().is_some_and(|u| user_ids.contains(u));
                            if !chosen {
                                assert_eq!(o.allow & (SEND_MESSAGES | kind.gate()), 0, "{o:?} kept a way in");
                            }
                        }
                        assert_eq!(read_access(&after, E, kind), target, "{start:?}");
                    } else {
                        assert_eq!(read_access(&after, E, kind), ChannelAccessMode::Everyone, "{start:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn other_bits_are_kept() {
        // @everyone may not send here (read-only); mods may manage messages. Going private and
        // back keeps both.
        let start = vec![role(E, 0, SEND_MESSAGES), role("mods", 32, 0)];
        let private = apply(start.clone(), &plan(&start, AccessKind::Text, &selected(&["mods"], &[])));
        assert!(private.contains(&role(E, 0, SEND_MESSAGES | READ_MESSAGES)));
        let back = apply(private.clone(), &plan(&private, AccessKind::Text, &ChannelAccessMode::Everyone));
        assert!(back.contains(&role(E, 0, SEND_MESSAGES)), "{back:?}");
        assert!(back.iter().any(|o| o.role_id.as_deref() == Some("mods") && o.allow & 32 != 0), "{back:?}");
        assert_eq!(read_access(&back, E, AccessKind::Text), ChannelAccessMode::Everyone);
    }

    #[test]
    fn removing_someone_takes_their_way_in() {
        let grant = AccessKind::Text.grant();
        let start = vec![role(E, 0, READ_MESSAGES), user("bob", grant, 0), user("carol", grant, 0)];
        let writes = plan(&start, AccessKind::Text, &selected(&[], &["carol"]));
        assert_eq!(writes, vec![user("bob", 0, 0)], "only bob changes");
        let after = apply(start, &writes);
        assert_eq!(read_access(&after, E, AccessKind::Text), selected(&[], &["carol"]));
    }

    #[test]
    fn nothing_changes_nothing_is_written() {
        let grant = AccessKind::Text.grant();
        let start = vec![role(E, 0, READ_MESSAGES), role("mods", grant, 0)];
        assert!(plan(&start, AccessKind::Text, &selected(&["mods"], &[])).is_empty());
        assert!(plan(&[], AccessKind::Text, &ChannelAccessMode::Everyone).is_empty());
    }

    #[test]
    fn the_default_role_is_never_a_chosen_one() {
        let writes = plan(&[], AccessKind::Text, &selected(&[E, "mods", "mods"], &["bob", "bob", ""]));
        assert_eq!(writes.iter().filter(|w| w.role_id.as_deref() == Some(E)).count(), 1);
        assert_eq!(writes.len(), 3, "{writes:?}");
    }

    #[test]
    fn custom_is_read_and_never_written() {
        // A member kept out of an open channel.
        assert_eq!(read_access(&[user("bob", 0, READ_MESSAGES)], E, AccessKind::Text), ChannelAccessMode::Custom);
        // A drop box: closed, but @everyone may send.
        assert_eq!(read_access(&[role(E, SEND_MESSAGES, READ_MESSAGES)], E, AccessKind::Text), ChannelAccessMode::Custom);
        // Someone allowed to send without reading.
        assert_eq!(read_access(&[role(E, 0, READ_MESSAGES), user("bob", SEND_MESSAGES, 0)], E, AccessKind::Text), ChannelAccessMode::Custom);
        // Closed, and allowed back in the same override: that is open.
        assert_eq!(read_access(&[role(E, READ_MESSAGES, READ_MESSAGES)], E, AccessKind::Text), ChannelAccessMode::Everyone);
        assert!(plan_access(&[], E, AccessKind::Text, &ChannelAccessMode::Custom).is_err());
    }

    /// The security review's case: bob holds the chosen role "mods" but a user override keeps
    /// him out. Going private must not leave him Read-denied with Send allowed by "mods" (a
    /// drop box): his override is denied Send too. Reopening lets him all the way back in.
    #[test]
    fn a_member_kept_out_is_denied_send_too() {
        let start = [user("bob", 0, READ_MESSAGES)];
        for kind in [AccessKind::Text, AccessKind::Voice] {
            let gate = kind.gate();
            let start = vec![ChannelOverride { deny: gate, ..start[0].clone() }];
            let after = apply(start.clone(), &plan(&start, kind, &selected(&["mods"], &[])));
            let bob = after.iter().find(|o| o.user_id.as_deref() == Some("bob")).unwrap();
            assert_eq!(bob.deny & (gate | SEND_MESSAGES), gate | SEND_MESSAGES, "{kind:?}: {bob:?}");
            assert_eq!(effective(&after, &["mods"], Some("bob")) & (READ_MESSAGES | SEND_MESSAGES), 0, "{kind:?}: neither read nor send");
            assert_eq!(read_access(&after, E, kind), selected(&["mods"], &[]));
            let back = apply(after.clone(), &plan(&after, kind, &ChannelAccessMode::Everyone));
            assert!(back.iter().all(|o| o.user_id.as_deref() != Some("bob")), "{back:?}");
        }
    }

    /// The host's drop-box rule as `keydir` applies it: may ask for the readers when it reads,
    /// or when Send is effective AND some override that applies allows Send explicitly.
    fn may_ask_readers(overrides: &[ChannelOverride], roles: &[&str], user: &str) -> bool {
        let p = effective(overrides, roles, Some(user));
        let applies = |o: &&ChannelOverride| o.role_id.as_deref() == Some(E) || o.role_id.as_deref().is_some_and(|r| roles.contains(&r)) || o.user_id.as_deref() == Some(user);
        let explicit_send = overrides.iter().filter(applies).any(|o| o.allow & SEND_MESSAGES != 0);
        p & READ_MESSAGES != 0 || (explicit_send && p & SEND_MESSAGES != 0)
    }

    /// Effective permissions the way the host computes them for a member with the default
    /// permissions: @everyone's override, then the member's roles' (in the order given), then
    /// their own.
    fn effective(overrides: &[ChannelOverride], roles: &[&str], user: Option<&str>) -> i64 {
        let mut p = SEND_MESSAGES | READ_MESSAGES | ATTACH_FILES | ADD_REACTIONS | CONNECT_VOICE | 4096;
        let mut step = |o: &ChannelOverride| {
            p &= !o.deny;
            p |= o.allow;
        };
        overrides.iter().filter(|o| o.role_id.as_deref() == Some(E)).for_each(&mut step);
        for r in roles {
            overrides.iter().filter(|o| o.role_id.as_deref() == Some(*r)).for_each(&mut step);
        }
        if let Some(u) = user {
            overrides.iter().filter(|o| o.user_id.as_deref() == Some(u)).for_each(&mut step);
        }
        p
    }

    /// Over every starting state the plans may meet: after Selected, nobody who can't read is
    /// left able to ask for the readers (no drop box), whatever roles they hold.
    #[test]
    fn selected_never_makes_a_drop_box() {
        let grant = AccessKind::Text.grant();
        let starts = [
            vec![],
            vec![user("bob", 0, READ_MESSAGES)],
            vec![user("bob", SEND_MESSAGES, READ_MESSAGES), role("old", SEND_MESSAGES, READ_MESSAGES)],
            vec![role(E, 0, READ_MESSAGES), role("mods", grant, 0), role("old", 0, READ_MESSAGES), user("bob", 0, READ_MESSAGES)],
        ];
        let role_sets: [&[&str]; 5] = [&[], &["mods"], &["old"], &["mods", "old"], &["old", "mods"]];
        for kind in [AccessKind::Text, AccessKind::Voice] {
            for start in &starts {
                for target in [selected(&["mods"], &[]), selected(&["mods", "x"], &["carol"]), selected(&[], &[])] {
                    let after = apply(start.clone(), &plan(start, kind, &target));
                    for roles in role_sets {
                        for who in ["bob", "dave"] {
                            let p = effective(&after, roles, Some(who));
                            if p & READ_MESSAGES == 0 {
                                assert!(!may_ask_readers(&after, roles, who), "{kind:?} {start:?} -> {target:?}: {who} with {roles:?} is a drop box: {after:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_kept_out_member_without_send_denied_reads_as_custom() {
        let grant = AccessKind::Text.grant();
        let risky = [role(E, 0, READ_MESSAGES), role("mods", grant, 0), user("bob", 0, READ_MESSAGES)];
        assert_eq!(read_access(&risky, E, AccessKind::Text), ChannelAccessMode::Custom);
        let safe = [role(E, 0, READ_MESSAGES), role("mods", grant, 0), user("bob", 0, READ_MESSAGES | SEND_MESSAGES)];
        assert_eq!(read_access(&safe, E, AccessKind::Text), selected(&["mods"], &[]));
    }

    #[test]
    fn a_partial_or_oversized_list_is_an_error() {
        let one = serde_json::json!({ "role_id": "r", "user_id": null, "allow": 1, "deny": 2 });
        assert_eq!(parse_overrides(&serde_json::json!([one.clone()])).unwrap(), vec![role("r", 1, 2)]);
        assert!(parse_overrides(&serde_json::json!([one.clone(), { "role_id": "r", "user_id": "u", "allow": 1, "deny": 2 }])).is_err(), "one bad entry");
        assert!(parse_overrides(&serde_json::json!([one.clone(), { "user_id": "u" }])).is_err(), "missing bits");
        assert!(parse_overrides(&serde_json::json!(null)).is_err(), "no list");
        let at_cap = serde_json::Value::Array(vec![one.clone(); MAX_CHANNEL_OVERRIDES]);
        assert_eq!(parse_overrides(&at_cap).unwrap().len(), MAX_CHANNEL_OVERRIDES);
        let over = serde_json::Value::Array(vec![one; MAX_CHANNEL_OVERRIDES + 1]);
        assert!(parse_overrides(&over).is_err(), "cut short would plan from a partial view");
    }

    #[test]
    fn parses_only_well_formed_overrides() {
        let ok = serde_json::json!({ "role_id": "r", "user_id": null, "allow": 1, "deny": 2 });
        assert_eq!(parse_override(&ok), Some(role("r", 1, 2)));
        assert_eq!(parse_override(&serde_json::json!({ "role_id": "r", "user_id": "u", "allow": 1, "deny": 2 })), None);
        assert_eq!(parse_override(&serde_json::json!({ "user_id": "u", "allow": 1 })), None);
    }
}
