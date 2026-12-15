//! Hybrid post-quantum key exchange on the p2p transport: which group a connection really
//! negotiates, between Skwod endpoints and with older (classical-only) ones. Loopback only, no
//! discovery, no relay.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::NamedGroup;
use skwod_net::iroh_api::endpoint::{presets, Connection};
use skwod_net::iroh_api::RelayMode;
use skwod_net::{BiStream, BoxFuture, Discovery, Endpoint, EndpointAddr, EndpointId, Host, HostBackend, LiveKitTarget, Member, NetConfig, SecretKey};

const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;

fn local_only(mut cfg: NetConfig) -> NetConfig {
    cfg.public_fallback = false;
    cfg.discovery = Discovery::None;
    cfg.portmapper = false;
    cfg
}

/// The group a finished handshake agreed on (iroh hands it out as noq's rustls handshake data).
fn group(conn: &Connection) -> NamedGroup {
    let data = conn.handshake_data().expect("handshake finished");
    let data = data.downcast::<noq::crypto::rustls::HandshakeData>().expect("rustls handshake data");
    data.negotiated_key_exchange_group.expect("a key-exchange group")
}

/// A provider with only the given groups.
fn only(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: groups.to_vec(), ..aws_lc_rs::default_provider() })
}

/// What builds before this change offered (iroh's ring provider): classical groups only.
fn older_build() -> Arc<CryptoProvider> {
    only(&[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1])
}

/// An endpoint with a provider of our choosing, the way an older build or a hybrid-only host
/// would bind it. `host`: it accepts the Skwod ALPN.
async fn raw(provider: Arc<CryptoProvider>, host: bool) -> Endpoint {
    let mut b = Endpoint::builder(presets::Minimal).crypto_provider(provider).relay_mode(RelayMode::Disabled);
    if host {
        b = b.alpns(vec![skwod_net::ALPN.to_vec()]);
    }
    b.bind().await.unwrap()
}

fn loopback(ep: &Endpoint) -> EndpointAddr {
    let mut addr = EndpointAddr::new(ep.id());
    for sock in ep.bound_sockets() {
        let lo: SocketAddr = match sock {
            SocketAddr::V4(_) => ([127, 0, 0, 1], sock.port()).into(),
            SocketAddr::V6(_) => ([0u16, 0, 0, 0, 0, 0, 0, 1], sock.port()).into(),
        };
        addr = addr.with_ip_addr(lo);
    }
    addr
}

/// Connect `client` to `host` and return the group each side saw (`Err`: the dial failed).
async fn dial(client: &Endpoint, host: &Endpoint) -> Result<(NamedGroup, NamedGroup), String> {
    let accepting = {
        let host = host.clone();
        tokio::spawn(async move {
            let incoming = host.accept().await.ok_or("endpoint closed")?;
            incoming.await.map_err(|e| e.to_string())
        })
    };
    let dialed = tokio::time::timeout(Duration::from_secs(10), client.connect(loopback(host), skwod_net::ALPN)).await;
    let conn = match dialed {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            accepting.abort();
            return Err(e.to_string());
        }
        Err(_) => {
            accepting.abort();
            return Err("timed out".into());
        }
    };
    let accepted = tokio::time::timeout(Duration::from_secs(10), accepting).await.map_err(|_| "accept timed out")?.unwrap()?;
    let groups = (group(&conn), group(&accepted));
    conn.close(0u32.into(), b"done");
    Ok(groups)
}

/// Two endpoints bound by Skwod (`skwod_net::bind`, the code path every host, member and throwaway
/// endpoint takes) agree on the hybrid group, on both sides. Repeated with fresh endpoints: the
/// ClientHello is now larger than one QUIC Initial packet, and rustls varies its extension order.
#[tokio::test(flavor = "multi_thread")]
async fn skwod_endpoints_negotiate_the_hybrid_group() {
    for _ in 0..50 {
        let host = skwod_net::bind(&local_only(NetConfig::host(SecretKey::generate()))).await.unwrap();
        let member = skwod_net::bind(&local_only(NetConfig::member())).await.unwrap();
        assert_eq!(dial(&member, &host).await.unwrap(), (HYBRID, HYBRID));
        member.close().await;
        host.close().await;
    }
}

/// A host that accepts ONLY the hybrid group: a Skwod member still connects, so the group above is
/// really negotiated; a classical-only endpoint cannot (which is what makes the check meaningful).
#[tokio::test(flavor = "multi_thread")]
async fn a_hybrid_only_host_accepts_a_skwod_member_and_refuses_a_classical_one() {
    let host = raw(only(&[kx_group::X25519MLKEM768]), true).await;
    let member = skwod_net::bind(&local_only(NetConfig::member())).await.unwrap();
    assert_eq!(dial(&member, &host).await.unwrap(), (HYBRID, HYBRID));
    let old = raw(older_build(), false).await;
    assert!(dial(&old, &host).await.is_err(), "a classical-only endpoint cannot complete the handshake");
    for ep in [member, old, host] {
        ep.close().await;
    }
}

/// Compatibility, both ways round: an older member reaches a new host, and a new member reaches an
/// older host, on X25519.
#[tokio::test(flavor = "multi_thread")]
async fn older_endpoints_still_connect_on_a_classical_group() {
    let host = skwod_net::bind(&local_only(NetConfig::host(SecretKey::generate()))).await.unwrap();
    let old_member = raw(older_build(), false).await;
    assert_eq!(dial(&old_member, &host).await.unwrap(), (NamedGroup::X25519, NamedGroup::X25519));

    let old_host = raw(older_build(), true).await;
    let member = skwod_net::bind(&local_only(NetConfig::member())).await.unwrap();
    assert_eq!(dial(&member, &old_host).await.unwrap(), (NamedGroup::X25519, NamedGroup::X25519));
    for ep in [host, old_member, old_host, member] {
        ep.close().await;
    }
}

struct Nothing;
impl HostBackend for Nothing {
    fn serve_http(&self, _: EndpointId, _: bool, _: BiStream) -> BoxFuture<()> {
        Box::pin(async {})
    }
    fn authorize_voice(&self, _: String) -> BoxFuture<bool> {
        Box::pin(async { false })
    }
    fn authorize_room(&self, _: String, _: String, _: String) -> BoxFuture<bool> {
        Box::pin(async { false })
    }
    fn livekit(&self) -> BoxFuture<Option<LiveKitTarget>> {
        Box::pin(async { None })
    }
}

/// Through the real host (its accept loop, address validation by Retry) and the real member
/// (`Member::connect`): the member's connection is hybrid, and an older member's dial to the
/// same host is accepted on X25519.
#[tokio::test(flavor = "multi_thread")]
async fn the_real_host_accepts_new_members_on_the_hybrid_group_and_old_ones_on_x25519() {
    let host = Host::start(&local_only(NetConfig::host(SecretKey::generate())), Arc::new(Nothing)).await.unwrap();
    let member = Member::connect(&local_only(NetConfig::member()), host.loopback_addr()).await.unwrap();
    assert_eq!(group(&member.connection().await.unwrap()), HYBRID);

    let old = raw(older_build(), false).await;
    let conn = tokio::time::timeout(Duration::from_secs(10), old.connect(host.loopback_addr(), skwod_net::ALPN)).await.unwrap().unwrap();
    assert_eq!(group(&conn), NamedGroup::X25519);
    old.close().await;
    member.close().await;
    host.shutdown().await;
}
