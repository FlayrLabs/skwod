//! How `skwod-bot` reaches its server: a plain `https://` address, or a Skwod key dialed
//! peer-to-peer (`docs/P2P.md`), the way the apps reach a server that has no address.

use std::sync::Arc;
use std::time::Duration;

use skwod_core::{p2p_connect, p2p_format_invite, p2p_parse_invite, P2pSession};

/// How often a peer-to-peer connection is looked at.
const CHECK_EVERY: Duration = Duration::from_secs(30);
const CHECK_TIMEOUT_MS: u32 = 10_000;
/// Unanswered checks in a row before the host is dialed afresh.
const MISSES: u32 = 2;
const MAX_DIAL_WAIT: Duration = Duration::from_secs(60);

/// What `--server` names, in the form kept in `bot.json`: a web address as it was given, or
/// `skwod://join/<key>`. Anything after the key (a join code, which is a secret) is dropped.
pub fn canonical(server: &str) -> Result<String, String> {
    let s = server.trim();
    let is_invite = s.starts_with("skwod://") || s.starts_with("https://skwod.io/join#");
    if !is_invite && (s.starts_with("https://") || s.starts_with("http://")) {
        return Ok(s.trim_end_matches('/').to_string());
    }
    let invite = if is_invite { p2p_parse_invite(s.to_string()).map(|i| i.node_id) } else { Ok(s.to_string()) };
    // Never echoes what was given: it can hold a join code.
    invite
        .and_then(|node| p2p_format_invite(node, None))
        .map_err(|_| "--server must be an https:// address, a Skwod key or a skwod:// invite link".into())
}

/// An open way to the server.
pub struct Link {
    /// The URL every request goes to.
    pub base: String,
    session: Option<Arc<P2pSession>>,
}

impl Link {
    /// `server` in its [`canonical`] form. Dials once.
    pub async fn open(server: &str) -> Result<Self, String> {
        if !server.starts_with("skwod://") {
            return Ok(Link { base: server.to_string(), session: None });
        }
        let invite = p2p_parse_invite(server.to_string()).map_err(|_| "the server's key is not valid")?;
        // Until told, the core refuses any dial that may use a relay.
        skwod_core::p2p::p2p_relays_init(true);
        let session = p2p_connect(invite.node_id, true).await.map_err(|e| format!("cannot reach the server: {e}"))?;
        Ok(Link { base: session.base_url(), session: Some(session) })
    }

    /// [`Link::open`], again and again until it works: the server may start after the bot.
    pub async fn open_patiently(server: &str) -> Result<Self, String> {
        // A key that cannot be read never will be.
        if server.starts_with("skwod://") {
            p2p_parse_invite(server.to_string()).map_err(|_| "the server's key is not valid")?;
        }
        let mut wait = Duration::from_secs(5);
        loop {
            match Self::open(server).await {
                Ok(link) => return Ok(link),
                Err(e) => eprintln!("skwod-bot: {e}; trying again in {}s", wait.as_secs()),
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(MAX_DIAL_WAIT);
        }
    }

    /// What clients of this link present for `token`. Over peer-to-peer the core keeps the token
    /// and hands out a stand-in; a plain address takes the token itself.
    pub async fn credential(&self, token: &str) -> Result<String, String> {
        match &self.session {
            Some(s) => s.sign_in(token.to_string()).await.ok_or_else(|| "the connection to the server closed".into()),
            None => Ok(token.to_string()),
        }
    }

    /// Keep the connection alive. Returns only when it is beyond repair, with why; a plain
    /// address never returns.
    pub async fn watch(&self) -> String {
        let Some(s) = &self.session else { return std::future::pending().await };
        let mut misses = 0;
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            let health = s.check(CHECK_TIMEOUT_MS).await;
            if !health.proxy_ok {
                let front = s.clone().ensure_front().await;
                // Every client is bound to the old URL, so a moved one means starting over.
                if front.base_url != self.base || front.credential.is_some() || s.proxy_closed() {
                    return "the local connection moved; start the bot again".into();
                }
                continue;
            }
            misses = if health.upstream_ok { 0 } else { misses + 1 };
            if misses >= MISSES {
                // Paced by the core, and the next check tries again.
                if let Err(e) = s.reconnect(None).await {
                    eprintln!("skwod-bot: cannot reach the server: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Any valid ed25519 public key in z-base-32.
    const KEY: &str = "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy";

    #[test]
    fn web_addresses_stay_as_they_are() {
        assert_eq!(canonical("https://chat.example/").unwrap(), "https://chat.example");
        assert_eq!(canonical("http://127.0.0.1:3020").unwrap(), "http://127.0.0.1:3020");
    }

    #[test]
    fn a_key_or_an_invite_becomes_the_key_alone() {
        let want = format!("skwod://join/{KEY}");
        for given in [KEY.to_string(), want.clone(), format!("{want}#SKWD-AB12-CD34"), format!("https://skwod.io/join#{KEY}.SKWD-AB12-CD34")] {
            assert_eq!(canonical(&given).unwrap(), want);
        }
    }

    #[test]
    fn anything_else_is_refused_without_repeating_it() {
        for given in ["", "chat.example", "skwod://join/nope#SECRET-CODE", "ftp://x"] {
            let e = canonical(given).unwrap_err();
            assert!(!e.contains("SECRET"));
        }
    }

    #[tokio::test]
    async fn a_plain_address_takes_the_token_itself() {
        let link = Link::open("https://chat.example").await.unwrap();
        assert_eq!(link.base, "https://chat.example");
        assert_eq!(link.credential("tok").await.unwrap(), "tok");
    }
}
