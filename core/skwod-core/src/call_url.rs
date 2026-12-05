//! Build 52: which call-server URL a call may connect to.
//!
//! The URL comes from the host (`/api/voice/token`). Through a p2p session the core replaces the
//! host's own `ws://` call server with its tunnel URL (`ws://127.0.0.1:<port>/<secret>/lk`), and
//! the apps then treat the call server as being on this device.
//!
//! Threat model: a malicious skwod owner trying to make members' devices open a WebSocket to
//! something on the member's own device or network (another app's service, another session's
//! front, the router, a printer). Nothing the host says is an input to the rule (its voice
//! config included), and the rule is the same over p2p and https:
//!
//! - The URL is read by a WHATWG parser (the `url` crate; WebKit and OkHttp follow the same
//!   standard), never by string splitting. The raw text must be plain: ASCII, no whitespace or
//!   control characters, no `\` anywhere and no `%` or `@` in the authority. Scheme `ws`, `wss`,
//!   `http` or `https`; no user name or password.
//! - The core's own tunnel URL, compared whole after normalization, is accepted.
//! - Anything else must be TLS (`wss` / `https`, audit L9): a cleartext URL would carry the
//!   call token and the signalling in the clear past every network on the way. The one
//!   exception is the Mac's own call server on its loopback address (below).
//! - An IP literal is accepted only when it is global unicast (`skwod_net::endpoint::is_global`,
//!   the rule the transport applies to host-signed addresses; it refuses every IPv6 form with an
//!   embedded IPv4 address other than `::ffff:a.b.c.d`, which is judged by its IPv4 address).
//!   One exception, kept on purpose: with no p2p session, a skwod reached at a loopback address
//!   (a Mac hosting its own server, signed in at `http://127.0.0.1:<port>`) may use that same
//!   loopback address for its own call server — the member and the host are the same machine.
//! - A domain name: single-label names and local suffixes (`.local`, `.localhost`, `.lan`,
//!   `.home`, `.home.arpa`, `.internal`, `.intranet`, `.corp`, `.private`) are refused. Any other
//!   name is resolved here and every answer must be global unicast.
//!   Residual (docs/SECURITY.md): the media engine resolves the name again when it dials, so a
//!   name that answers differently then (DNS rebinding) is not caught. The impact is one
//!   WebSocket handshake carrying a call token the host itself issued.
//!
//! What was checked is what is dialed: the apps get the normalized, serialized URL.

use std::net::IpAddr;

/// How the skwod is reached.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Route<'a> {
    /// Over p2p. `tunnel`: the session's own tunnel URL, when the call goes through it.
    P2p { tunnel: Option<&'a str> },
    /// Directly at `api_base`, with no p2p session. `hosted_here`: the base of the skwod this
    /// device itself runs, as registered by the Mac host (`set_hosted_here`).
    Direct { api_base: &'a str, hosted_here: Option<&'a str> },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Dial this (normalized) URL.
    Ok(String),
    /// A domain name to resolve first: ask again with its addresses.
    Resolve { host: String, port: u16 },
    Refused,
}

/// Build 52 review (L1): the base URL of the skwod this device itself runs (the Mac host's own
/// server), registered by the app's host manager. Only a loopback base with no path counts.
static HOSTED_HERE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Register (or clear, with None) the base URL of the skwod this device runs itself — called only
/// by the Mac app's host manager for the server it started. Only then may that skwod's call
/// server be on this device's loopback (`check`).
#[uniffi::export]
pub fn set_hosted_here(base_url: Option<String>) {
    let base = base_url.map(|b| b.trim().trim_end_matches('/').to_string()).filter(|b| {
        url::Url::parse(b).ok().is_some_and(|u| u.path() == "/" && u.query().is_none() && ip_of(&u).is_some_and(|ip| ip.is_loopback()))
    });
    *HOSTED_HERE.lock().unwrap_or_else(|e| e.into_inner()) = base;
}

pub(crate) fn hosted_here() -> Option<String> {
    HOSTED_HERE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Names that are never public.
const LOCAL_SUFFIXES: [&str; 9] = [".local", ".localhost", ".lan", ".home", ".home.arpa", ".internal", ".intranet", ".corp", ".private"];

/// The raw text is plain enough to be read one way only.
fn plain(raw: &str) -> bool {
    if !raw.bytes().all(|b| b.is_ascii_graphic()) || raw.contains('\\') {
        return false;
    }
    let Some((_, rest)) = raw.split_once("://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.contains('%') && !authority.contains('@')
}

/// Parse with the allowlist's front checks. None: refused.
fn parse(raw: &str) -> Option<url::Url> {
    if !plain(raw) {
        return None;
    }
    let u = url::Url::parse(raw).ok()?;
    if !matches!(u.scheme(), "ws" | "wss" | "http" | "https") || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    u.host()?;
    Some(u)
}

/// The URL as it will be dialed: normalized by the parser, without the `/` it adds to an empty
/// path (the call SDKs append their own path).
fn serialized(u: &url::Url, raw: &str) -> String {
    let s = u.as_str();
    let raw_has_path = raw.split_once("://").is_some_and(|(_, rest)| rest.contains('/'));
    if u.path() == "/" && u.query().is_none() && u.fragment().is_none() && !raw_has_path {
        s.trim_end_matches('/').to_string()
    } else {
        s.to_string()
    }
}

fn ip_of(u: &url::Url) -> Option<IpAddr> {
    match u.host()? {
        url::Host::Ipv4(v4) => Some(IpAddr::V4(v4)),
        url::Host::Ipv6(v6) => Some(IpAddr::V6(v6)),
        url::Host::Domain(_) => None,
    }
}

fn domain_of(u: &url::Url) -> Option<String> {
    match u.host()? {
        url::Host::Domain(d) => Some(d.trim_end_matches('.').to_ascii_lowercase()),
        _ => None,
    }
}

/// A resolved answer as the network will route it: on an IPv6-only network with DNS64, a public
/// IPv4-only name comes back as `64:ff9b::a.b.c.d` (RFC 6052), which is judged by its IPv4
/// address. Only for answers: an IP literal in the URL is never unwrapped.
fn answer(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip {
        let s = v6.segments();
        if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
            let o = v6.octets();
            return IpAddr::V4(std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]));
        }
    }
    ip
}

/// A name that is never public: single-label, `localhost`, or under a local suffix.
pub(crate) fn local_name(name: &str) -> bool {
    !name.contains('.') || LOCAL_SUFFIXES.iter().any(|suffix| name.ends_with(suffix) || name == &suffix[1..])
}

/// The check. `resolved`: the addresses of a domain-name host, once they have been looked up.
pub(crate) fn check(raw: &str, route: Route<'_>, resolved: Option<&[IpAddr]>) -> Verdict {
    let Some(u) = parse(raw) else { return Verdict::Refused };
    let out = serialized(&u, raw);
    if let Route::P2p { tunnel: Some(t) } = route {
        if parse(t).is_some_and(|t| t == u) {
            return Verdict::Ok(out);
        }
    }
    let tls = matches!(u.scheme(), "wss" | "https");
    if let Some(ip) = ip_of(&u) {
        if skwod_net::endpoint::is_global(ip) {
            return if tls { Verdict::Ok(out) } else { Verdict::Refused };
        }
        // A Mac hosting its own skwod, signed in at its loopback address: its own call server.
        // Build 52 review (L1): on an explicit fact, not the URL's shape — the base must be the
        // one the Mac host registered (`set_hosted_here`), exactly, with no path (a front's base
        // has a secret path), and not a front or a retired base.
        let own_loopback = matches!(route, Route::Direct { api_base, hosted_here: Some(here) }
            if here == api_base.trim_end_matches('/')
                && !skwod_sync::client::is_front_suspect(api_base)
                && !skwod_sync::client::is_retired_base(api_base)
                && !skwod_sync::client::looks_like_front(api_base)
                && url::Url::parse(api_base).ok().is_some_and(|b| b.path() == "/" && b.query().is_none()
                    && ip_of(&b).is_some_and(|b| b.is_loopback() && b == ip)));
        return if own_loopback { Verdict::Ok(out) } else { Verdict::Refused };
    }
    let Some(name) = domain_of(&u) else { return Verdict::Refused };
    if !tls || local_name(&name) {
        return Verdict::Refused;
    }
    match resolved {
        None => Verdict::Resolve { host: name, port: u.port_or_known_default().unwrap_or(443) },
        Some(addrs) if !addrs.is_empty() && addrs.iter().all(|ip| skwod_net::endpoint::is_global(answer(*ip))) => Verdict::Ok(out),
        Some(_) => Verdict::Refused,
    }
}

/// [`check`], resolving a domain name with `resolve` when it needs to. Some: the URL to dial.
pub(crate) async fn checked_with<F, Fut>(raw: &str, route: Route<'_>, resolve: F) -> Option<String>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<IpAddr>>>,
{
    match check(raw, route, None) {
        Verdict::Ok(u) => Some(u),
        Verdict::Refused => None,
        Verdict::Resolve { host, port } => {
            let addrs = resolve(host, port).await?;
            match check(raw, route, Some(&addrs)) {
                Verdict::Ok(u) => Some(u),
                _ => None,
            }
        }
    }
}

/// [`checked_with`] the system resolver (bounded).
pub(crate) async fn checked(raw: &str, route: Route<'_>) -> Option<String> {
    checked_with(raw, route, |host, port| async move {
        let found = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::net::lookup_host((host.as_str(), port))).await.ok()?.ok()?;
        Some(found.map(|a| a.ip()).collect())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const TUNNEL: &str = "ws://127.0.0.1:50123/s3cr3t/lk";
    const P2P: Route<'static> = Route::P2p { tunnel: Some(TUNNEL) };
    const P2P_BARE: Route<'static> = Route::P2p { tunnel: None };
    const REMOTE: Route<'static> = Route::Direct { api_base: "https://chat.example.org", hosted_here: None };
    const PUBLIC: &[IpAddr] = &[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];

    #[test]
    fn the_real_tunnel_url_is_accepted_as_normalized() {
        assert_eq!(check(TUNNEL, P2P, None), Verdict::Ok(TUNNEL.into()));
        assert_eq!(check("WS://127.0.0.1:50123/s3cr3t/lk", P2P, None), Verdict::Ok(TUNNEL.into()), "upper-case scheme");
        assert_eq!(check(TUNNEL, P2P_BARE, None), Verdict::Refused, "not without a tunnel");
        assert_eq!(check(TUNNEL, REMOTE, None), Verdict::Refused);
    }

    #[test]
    fn local_and_tricky_hosts_are_refused() {
        let table = [
            "ws://127.0.0.1:7880",
            "ws://127.0.0.1:50124/s3cr3t/lk",
            "ws://127.0.0.1:50123/other/lk",
            "ws://0x7f.1:7880",
            "ws://2130706433:7880",
            "ws://127.1:7880",
            "ws://%31%32%37.0.0.1:7880",
            "ws://[::1]:7880",
            "ws://[::ffff:127.0.0.1]:7880",
            "ws://[::7f00:1]:7880",
            "ws://[64:ff9b::7f00:1]:7880",
            "ws://[2002:7f00:1::]:7880",
            "ws://[ff02::1]:7880",
            "ws://a@127.0.0.1:7880",
            "ws://127.0.0.1\\@evil.com",
            "ws://localhost:7880",
            "ws://LOCALHOST.:7880",
            "ws://foo.localhost:7880",
            "ws://router.lan",
            "ws://printer.local:631",
            "ws://nas.home.arpa",
            "ws://db.internal",
            "ws://intranet",
            "ws://0.0.0.0:7880",
            "ws://224.0.0.1:7880",
            "ws://198.18.0.1:7880",
            "ws://10.0.0.2:7880",
            "ws://192.168.1.1:7880",
            "ws://169.254.169.254",
            "ws://[fe80::1]:7880",
            "ws://[fd00::1]:7880",
            "ws://100.64.0.1:7880",
            "ftp://8.8.8.8",
            "ws://8.8.8.8 /x",
            "ws://exämple.org",
            "not a url",
        ];
        for raw in table {
            for route in [P2P, P2P_BARE, REMOTE] {
                assert_eq!(check(raw, route, Some(PUBLIC)), Verdict::Refused, "{raw} via {route:?}");
            }
        }
    }

    #[test]
    fn a_name_is_accepted_only_when_every_answer_is_global() {
        // What the host lists in its own voice config is not an input: a name is judged by its answers.
        for route in [P2P, P2P_BARE, REMOTE] {
            assert_eq!(check("wss://lk.example.org", route, None), Verdict::Resolve { host: "lk.example.org".into(), port: 443 });
            assert_eq!(check("wss://lk.example.org", route, Some(PUBLIC)), Verdict::Ok("wss://lk.example.org".into()));
            let lan = [IpAddr::V4(Ipv4Addr::new(192, 168, 0, 9))];
            assert_eq!(check("wss://lk.example.org", route, Some(&lan)), Verdict::Refused);
            let mixed = [IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), IpAddr::V4(Ipv4Addr::LOCALHOST)];
            assert_eq!(check("wss://localtest.me:7880", route, Some(&mixed)), Verdict::Refused, "any local answer refuses");
            assert_eq!(check("wss://lk.example.org", route, Some(&[])), Verdict::Refused, "no answer refuses");
        }
        assert_eq!(check("wss://LK.Example.org.:443/rtc", P2P, Some(PUBLIC)), Verdict::Ok("wss://lk.example.org./rtc".into()));
    }

    #[test]
    fn a_dns64_answer_is_judged_by_its_ipv4_address() {
        let public: [IpAddr; 1] = ["64:ff9b::808:808".parse().unwrap()];
        assert_eq!(check("wss://lk.example.org", P2P, Some(&public)), Verdict::Ok("wss://lk.example.org".into()));
        let lan: [IpAddr; 1] = ["64:ff9b::c0a8:107".parse().unwrap()];
        assert_eq!(check("wss://lk.example.org", P2P, Some(&lan)), Verdict::Refused, "64:ff9b::192.168.1.7");
        assert_eq!(check("ws://[64:ff9b::808:808]:7880", P2P, None), Verdict::Refused, "never for a literal");
    }

    /// Audit L9: a call server the host hands out must be TLS, except the tunnel and the Mac's
    /// own loopback call server.
    #[test]
    fn a_cleartext_call_server_is_refused() {
        for raw in ["ws://8.8.8.8:7880", "http://8.8.8.8:7880", "ws://lk.example.org", "WS://lk.example.org", "http://[2606:4700::1111]"] {
            for route in [P2P, P2P_BARE, REMOTE] {
                assert_eq!(check(raw, route, Some(PUBLIC)), Verdict::Refused, "{raw} via {route:?}");
            }
        }
        assert_eq!(check("https://8.8.8.8", REMOTE, None), Verdict::Ok("https://8.8.8.8".into()));
        assert_eq!(check(TUNNEL, P2P, None), Verdict::Ok(TUNNEL.into()));
    }

    #[test]
    fn global_ip_literals_are_used_as_given() {
        assert_eq!(check("wss://8.8.8.8:7880", P2P, None), Verdict::Ok("wss://8.8.8.8:7880".into()));
        assert_eq!(check("wss://[2606:4700::1111]", REMOTE, None), Verdict::Ok("wss://[2606:4700::1111]".into()));
    }

    #[test]
    fn a_mac_hosting_its_own_skwod_reaches_its_own_call_server() {
        // Build 52 review (L1): only the base registered as hosted here (`set_hosted_here`).
        let mac = Route::Direct { api_base: "http://127.0.0.1:3477", hosted_here: Some("http://127.0.0.1:3477") };
        assert_eq!(check("ws://127.0.0.1:7880", mac, None), Verdict::Ok("ws://127.0.0.1:7880".into()));
        assert_eq!(check("ws://[::1]:7880", mac, None), Verdict::Refused, "another loopback address is not its own");
        let unregistered = Route::Direct { api_base: "http://127.0.0.1:3477", hosted_here: None };
        assert_eq!(check("ws://127.0.0.1:7880", unregistered, None), Verdict::Refused, "a loopback base nobody registered (a port-forward)");
        let other = Route::Direct { api_base: "http://127.0.0.1:3478", hosted_here: Some("http://127.0.0.1:3477") };
        assert_eq!(check("ws://127.0.0.1:7880", other, None), Verdict::Refused, "not the registered base");
        // A p2p front whose session lookup missed: its base is loopback with a secret path.
        let front = Route::Direct { api_base: "http://127.0.0.1:50123/s3cr3t", hosted_here: None };
        assert_eq!(check("ws://127.0.0.1:6379", front, None), Verdict::Refused);
        let front_registered = Route::Direct { api_base: "http://127.0.0.1:50123/s3cr3t", hosted_here: Some("http://127.0.0.1:50123/s3cr3t") };
        assert_eq!(check("ws://127.0.0.1:6379", front_registered, None), Verdict::Refused, "never a base with a path");
        let lan = Route::Direct { api_base: "https://192.168.1.20:8443", hosted_here: Some("https://192.168.1.20:8443") };
        assert_eq!(check("wss://192.168.1.20:7880", lan, None), Verdict::Refused, "only loopback, never a private address");
    }

    #[test]
    fn the_hosted_here_registry_round_trips() {
        set_hosted_here(Some("http://127.0.0.1:3477/".into()));
        assert_eq!(hosted_here().as_deref(), Some("http://127.0.0.1:3477"));
        set_hosted_here(Some("https://chat.example.org".into()));
        assert_eq!(hosted_here(), None, "only a loopback base can be hosted here");
        set_hosted_here(None);
        assert_eq!(hosted_here(), None);
    }

    #[tokio::test]
    async fn the_resolver_hook_decides_for_names() {
        let to = |ip: Ipv4Addr| move |_h: String, _p: u16| async move { Some(vec![IpAddr::V4(ip)]) };
        assert_eq!(checked_with("wss://lk.example.org", P2P, to(Ipv4Addr::new(192, 168, 1, 7))).await, None);
        assert_eq!(checked_with("wss://lk.example.org", P2P, to(Ipv4Addr::new(8, 8, 4, 4))).await.as_deref(), Some("wss://lk.example.org"));
        assert_eq!(checked_with(TUNNEL, P2P, |_h: String, _p: u16| async { panic!("no lookup for the tunnel") }).await.as_deref(), Some(TUNNEL));
        assert_eq!(checked_with("wss://lk.example.org", P2P, |_h: String, _p: u16| async { None }).await, None, "lookup failed");
    }
}
