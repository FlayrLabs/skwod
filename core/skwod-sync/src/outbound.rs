//! Every connection the sync engine opens on its own — HTTPS to a host, the realtime WebSocket,
//! the beacon's Nostr relays (directly or over Tor) — starts here, with the TLS setup of
//! `skwod-tls`: hybrid post-quantum key exchange preferred, classical kept for older servers.
//! Nothing else in this crate builds an HTTP client or opens a WebSocket (test below).
//!
//! The setup is handed over explicitly. Left to themselves, reqwest would use ring (no
//! post-quantum groups), and tokio-tungstenite would ask rustls for a process default, which is
//! not set unless something sets it: with two providers compiled in, that panics.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Response;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

/// An HTTP client builder: this crate's TLS setup (HTTP/1.1 only, as reqwest is built here) and
/// no redirects (`client::no_redirects`). Each call has its own TLS session store.
pub(crate) fn http() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_preconfigured_tls(skwod_tls::client_config(skwod_tls::ALPN_HTTP1))
        .redirect(crate::client::no_redirects())
}

fn ws_tls() -> Connector {
    Connector::Rustls(Arc::new(skwod_tls::client_config(&[])))
}

/// Open a WebSocket (`ws://` to loopback, or `wss://`).
pub(crate) async fn websocket<R: IntoClientRequest + Unpin>(
    request: R,
) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, Response), tokio_tungstenite::tungstenite::Error> {
    tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(ws_tls())).await
}

/// Open a WebSocket over a stream that is already connected (a Tor circuit).
pub(crate) async fn websocket_over<R, S>(
    request: R,
    stream: S,
) -> Result<(WebSocketStream<MaybeTlsStream<S>>, Response), tokio_tungstenite::tungstenite::Error>
where
    R: IntoClientRequest + Unpin,
    S: 'static + AsyncRead + AsyncWrite + Send + Unpin,
{
    tokio_tungstenite::client_async_tls_with_config(request, stream, None, Some(ws_tls())).await
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// No other way to make an HTTP client or open a WebSocket is used in this crate's code
    /// (tests may): anything else would not use the TLS setup above.
    #[test]
    fn every_connection_starts_here() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&src, &mut files);
        let banned = [
            "reqwest::Client::new(",
            "reqwest::Client::builder(",
            "ClientBuilder::new(",
            "reqwest::get(",
            "connect_async(",
            "connect_async_with_config(",
            "connect_async_tls_with_config(",
            "client_async(",
            "client_async_tls(",
            "client_async_tls_with_config(",
            "client_async_with_config(",
            "ClientConfig::builder(",
        ];
        let mut offenders = Vec::new();
        for path in files {
            let name = path.strip_prefix(&src).unwrap().to_string_lossy().to_string();
            let file = path.file_name().unwrap().to_string_lossy().to_string();
            if name == "outbound.rs" || file.starts_with("tests") || file.ends_with("_tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let code = text.split("#[cfg(test)]").next().unwrap_or(&text);
            for (i, line) in code.lines().enumerate() {
                if banned.iter().any(|p| line.contains(p)) {
                    offenders.push(format!("{name}:{}: {}", i + 1, line.trim()));
                }
            }
        }
        assert!(offenders.is_empty(), "open connections through outbound.rs:\n{}", offenders.join("\n"));
    }

    /// A wss:// connection gets this crate's TLS setup: a local TLS server sees a ClientHello
    /// that offers the hybrid group first. (It then refuses: no certificate is needed.)
    #[tokio::test]
    async fn a_secure_websocket_offers_the_hybrid_group() {
        let (groups, _) = hello_of(|addr| async move {
            let _ = super::websocket(format!("wss://localhost:{}/api/ws", addr.port())).await;
        })
        .await;
        assert_eq!(groups.first(), Some(&skwod_tls::POST_QUANTUM_GROUP));
    }

    /// Likewise for the HTTP client, which offers HTTP/1.1 only (reqwest is built without HTTP/2
    /// here; with a TLS config handed to it, it sets no ALPN of its own).
    #[tokio::test]
    async fn an_https_request_offers_the_hybrid_group_and_http1() {
        let (groups, alpn) = hello_of(|addr| async move {
            let client = super::http().no_proxy().build().unwrap();
            let _ = client.get(format!("https://localhost:{}/", addr.port())).send().await;
        })
        .await;
        assert_eq!(groups.first(), Some(&skwod_tls::POST_QUANTUM_GROUP));
        assert_eq!(alpn, vec![b"http/1.1".to_vec()]);
    }

    /// The same through the API client's own constructor.
    #[tokio::test]
    async fn the_api_client_offers_the_hybrid_group() {
        let (groups, _) = hello_of(|addr| async move {
            let client = crate::ApiClient::new(format!("https://localhost:{}", addr.port()));
            let _ = client.get("/api/auth/me").await;
        })
        .await;
        assert_eq!(groups.first(), Some(&skwod_tls::POST_QUANTUM_GROUP));
    }

    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use std::sync::{Arc, Mutex};

    type Hello = (Vec<rustls::NamedGroup>, Vec<Vec<u8>>);

    #[derive(Debug, Default)]
    struct Recorder(Mutex<Option<Hello>>);
    impl ResolvesServerCert for Recorder {
        fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            let groups = hello.named_groups().unwrap_or_default().to_vec();
            let alpn = hello.alpn().map(|a| a.map(<[u8]>::to_vec).collect()).unwrap_or_default();
            *self.0.lock().unwrap() = Some((groups, alpn));
            None
        }
    }

    /// Accept one TLS connection on loopback while `client` runs; what its ClientHello offered.
    async fn hello_of<F, Fut>(client: F) -> Hello
    where
        F: FnOnce(std::net::SocketAddr) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rec = Arc::new(Recorder::default());
        let config = rustls::ServerConfig::builder_with_provider(skwod_tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(rec.clone());
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(tcp).await;
        });
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), client(addr)).await;
        let _ = server.await;
        let hello = rec.0.lock().unwrap().take();
        hello.expect("a ClientHello arrived")
    }
}
