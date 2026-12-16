//! The TLS setup every connection Skwod makes uses: the p2p transport (iroh QUIC, its relay and
//! address-lookup connections), the core's HTTPS and WebSocket clients, and the server's outgoing
//! requests.
//!
//! - **Provider:** rustls on aws-lc-rs, always passed explicitly. ring, which other crates in
//!   the tree also compile, has no post-quantum groups.
//! - **Key exchange:** hybrid post-quantum `X25519MLKEM768` first. A client sends its key share
//!   together with a plain X25519 share, so a peer that only knows the classical groups answers
//!   on X25519 without an extra round trip. The classical groups X25519, P-256 and P-384 stay,
//!   so older apps, older servers and third-party services (push providers, relays, proxies)
//!   keep connecting. Only the key exchange changes: authentication is unchanged (iroh's node
//!   key, WebPKI certificates).
//! - **Process default:** [`provider`] also installs itself as rustls's process-wide default, if
//!   nothing else has. Code that builds a TLS config without naming a provider then gets this
//!   one, and does not panic because two providers are compiled in, or fall back to ring
//!   (arti does that when no default is set).

use std::sync::{Arc, OnceLock};

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, NamedGroup, RootCertStore};

/// The hybrid group this crate prefers.
pub const POST_QUANTUM_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// ALPN for an HTTP/1.1-only client (the core's HTTP client).
pub const ALPN_HTTP1: &[&[u8]] = &[b"http/1.1"];
/// ALPN for a client that speaks HTTP/2 and HTTP/1.1 (the server's outgoing client). This is what
/// reqwest itself offers when it builds the TLS config; with a config handed to it, it sets none.
pub const ALPN_HTTP2_AND_1: &[&[u8]] = &[b"h2", b"http/1.1"];

/// True for a hybrid post-quantum key-exchange group.
pub fn is_post_quantum(group: NamedGroup) -> bool {
    matches!(group, NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768 | NamedGroup::MLKEM768 | NamedGroup::MLKEM1024)
}

/// The provider: aws-lc-rs with `X25519MLKEM768, X25519, P-256, P-384`, in that order. Explicit,
/// so it does not depend on which rustls features other crates turn on.
///
/// The first call also installs it as the process default if none is installed yet.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let p = CryptoProvider {
                kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
                ..aws_lc_rs::default_provider()
            };
            // Err = another default was installed first; ours is still passed explicitly
            // everywhere Skwod builds a TLS config.
            let _ = p.clone().install_default();
            Arc::new(p)
        })
        .clone()
}

/// Make [`provider`] the process default, unless one is installed already. Call it at start-up,
/// before anything (arti, a WebSocket library) builds a TLS config on its own.
pub fn install_default() {
    let _ = provider();
}

/// The Mozilla root set (webpki-roots), loaded once.
fn web_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS.get_or_init(|| Arc::new(RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })).clone()
}

/// A client config for WebPKI servers (HTTPS, WSS): [`provider`], TLS 1.3 and 1.2, Mozilla's
/// roots, the given ALPN protocols (empty: none).
///
/// A **new config every call**: each has its own session-resumption store, so a client built for
/// one purpose never resumes a TLS session made for another (the core's anonymous requests rely
/// on that). Only the provider and the root set are shared.
pub fn client_config(alpn: &[&[u8]]) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports TLS 1.2 and 1.3")
        .with_root_certificates(web_roots())
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{verify_tls13_signature_with_raw_key, SupportedKxGroup, WebPkiSupportedAlgorithms};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
    use rustls::server::{AlwaysResolvesServerRawPublicKeys, ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use rustls::{ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection, SignatureScheme};
    use std::sync::Mutex;

    /// A provider like an older build's: only the given groups.
    fn only(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider { kx_groups: groups.to_vec(), ..aws_lc_rs::default_provider() })
    }

    /// A fresh Ed25519 key, used as a raw public key (RFC 7250, as iroh does): no certificate, and
    /// nothing committed.
    fn server_key() -> Arc<CertifiedKey> {
        let pkcs8 = ::aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&::aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
        let key = aws_lc_rs::default_provider().key_provider.load_private_key(der).unwrap();
        let spki = key.public_key().unwrap().as_ref().to_vec();
        Arc::new(CertifiedKey::new(vec![CertificateDer::from(spki)], key))
    }

    /// Trusts exactly one raw public key.
    #[derive(Debug)]
    struct Pinned(Vec<u8>, WebPkiSupportedAlgorithms);
    impl ServerCertVerifier for Pinned {
        fn verify_server_cert(&self, end: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
            if end.as_ref() == self.0.as_slice() { Ok(ServerCertVerified::assertion()) } else { Err(rustls::Error::General("wrong key".into())) }
        }
        fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.3 only".into()))
        }
        fn verify_tls13_signature(&self, msg: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature_with_raw_key(msg, &SubjectPublicKeyInfoDer::from(cert.as_ref()), dss, &self.1)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.1.supported_schemes()
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    /// Run a full in-memory handshake; the group each side negotiated, or the error.
    fn handshake(client: Arc<CryptoProvider>, server: Arc<CryptoProvider>) -> Result<(NamedGroup, NamedGroup), rustls::Error> {
        let key = server_key();
        let spki = key.cert[0].as_ref().to_vec();
        let server_config = ServerConfig::builder_with_provider(server)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(key)));
        let algs = client.signature_verification_algorithms;
        let client_config = ClientConfig::builder_with_provider(client)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned(spki, algs)))
            .with_no_client_auth();
        let mut c = ClientConnection::new(Arc::new(client_config), ServerName::try_from("example.org").unwrap())?;
        let mut s = ServerConnection::new(Arc::new(server_config))?;
        for _ in 0..20 {
            if !c.is_handshaking() && !s.is_handshaking() {
                break;
            }
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
            }
            s.process_new_packets()?;
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
            }
            c.process_new_packets()?;
        }
        assert!(!c.is_handshaking() && !s.is_handshaking(), "handshake finished");
        let group = |g: Option<&'static dyn SupportedKxGroup>| g.expect("a group was negotiated").name();
        Ok((group(c.negotiated_key_exchange_group()), group(s.negotiated_key_exchange_group())))
    }

    #[test]
    fn the_provider_prefers_the_hybrid_group_and_keeps_the_classical_ones() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, [NamedGroup::X25519MLKEM768, NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1]);
        assert!(is_post_quantum(names[0]) && !names[1..].iter().any(|g| is_post_quantum(*g)));
    }

    #[test]
    fn two_skwod_ends_agree_on_the_hybrid_group() {
        assert_eq!(handshake(provider(), provider()).unwrap(), (POST_QUANTUM_GROUP, POST_QUANTUM_GROUP));
    }

    /// A server that accepts ONLY the hybrid group: the handshake can succeed only if the hybrid
    /// group is really negotiated, so the result above is not an accident of preference.
    #[test]
    fn a_hybrid_only_server_accepts_skwod_and_refuses_a_classical_client() {
        let pq_only = only(&[kx_group::X25519MLKEM768]);
        assert_eq!(handshake(provider(), pq_only.clone()).unwrap(), (POST_QUANTUM_GROUP, POST_QUANTUM_GROUP));
        assert!(handshake(only(&[kx_group::X25519]), pq_only).is_err(), "a classical-only client cannot connect");
    }

    /// Older peers still connect, either way round, on a classical group.
    #[test]
    fn classical_only_peers_still_connect() {
        assert_eq!(handshake(provider(), only(&[kx_group::X25519])).unwrap(), (NamedGroup::X25519, NamedGroup::X25519));
        assert_eq!(handshake(only(&[kx_group::X25519]), provider()).unwrap(), (NamedGroup::X25519, NamedGroup::X25519));
        // A server without X25519 at all (some third-party services).
        assert_eq!(handshake(provider(), only(&[kx_group::SECP256R1])).unwrap(), (NamedGroup::secp256r1, NamedGroup::secp256r1));
    }

    /// Records what a client offered, then refuses (no certificate needed).
    #[derive(Debug, Default)]
    struct Recorder(Mutex<Option<Hello>>);
    /// The groups and ALPN protocols a ClientHello offered.
    type Hello = (Vec<NamedGroup>, Vec<Vec<u8>>);
    impl ResolvesServerCert for Recorder {
        fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            let groups = hello.named_groups().unwrap_or_default().to_vec();
            let alpn = hello.alpn().map(|a| a.map(<[u8]>::to_vec).collect()).unwrap_or_default();
            *self.0.lock().unwrap() = Some((groups, alpn));
            None
        }
    }

    /// The WebPKI client config (the one HTTPS and WSS use) offers the hybrid group first and the
    /// ALPN it was given.
    #[test]
    fn the_client_config_offers_the_hybrid_group_first_and_its_alpn() {
        for alpn in [ALPN_HTTP1, ALPN_HTTP2_AND_1, &[][..]] {
            let rec = Arc::new(Recorder::default());
            let server_config = ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_cert_resolver(rec.clone());
            let mut c = ClientConnection::new(Arc::new(client_config(alpn)), ServerName::try_from("example.org").unwrap()).unwrap();
            let mut s = ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            s.read_tls(&mut buf.as_slice()).unwrap();
            assert!(s.process_new_packets().is_err(), "the recorder refuses");
            let (groups, offered) = rec.0.lock().unwrap().take().expect("a ClientHello arrived");
            assert_eq!(groups.first(), Some(&POST_QUANTUM_GROUP));
            assert!(groups.contains(&NamedGroup::X25519));
            assert_eq!(offered, alpn.iter().map(|p| p.to_vec()).collect::<Vec<_>>());
        }
    }

    #[test]
    fn the_provider_becomes_the_process_default() {
        install_default();
        let default = CryptoProvider::get_default().expect("installed");
        assert_eq!(default.kx_groups[0].name(), POST_QUANTUM_GROUP);
    }
    /// Which group n0's public relays (the ones an invite may name) and its pkarr server agree
    /// with this client config. Network: not run by default (`cargo test -p skwod-tls -- --ignored
    /// --nocapture`). Prints the result; fails only if a handshake fails outright.
    #[test]
    #[ignore = "contacts n0's public servers"]
    fn n0_public_servers_probe() {
        use std::io::Write;
        for host in ["use1-1.relay.n0.iroh.link", "usw1-1.relay.n0.iroh.link", "euc1-1.relay.n0.iroh.link", "aps1-1.relay.n0.iroh.link", "dns.iroh.link"] {
            let tcp = std::net::TcpStream::connect((host, 443)).unwrap();
            let conn = ClientConnection::new(Arc::new(client_config(ALPN_HTTP1)), ServerName::try_from(host).unwrap().to_owned()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            tls.write_all(format!("HEAD / HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n").as_bytes()).unwrap();
            let group = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
            println!("{host}: {group:?}");
        }
    }
}
