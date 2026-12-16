//! Every HTTP request this server makes on its own (APNs, FCM, the push gateway, the call
//! server's checks and webhooks, music previews) starts from [`client`]: **no redirect is ever
//! followed**. reqwest follows up to ten by default, so an answer from a host — or from whoever
//! answers in its place — could send the request, with its body and its provider credentials
//! (APNs and FCM bearer tokens), to another host, or to an address this server must not reach on
//! anyone's say-so (its own network, cloud metadata). Code that wants to follow one does it by
//! hand, re-validating where it leads (`music.rs`).

/// A client builder that follows no redirect. The one way this server builds an HTTP client.
///
/// Its TLS is `skwod-tls`'s (hybrid post-quantum key exchange preferred, classical kept for
/// services that do not offer it), handed to reqwest explicitly: left to itself, reqwest uses
/// ring, which has no post-quantum groups. A config handed over gets no ALPN from reqwest, so it
/// offers here what reqwest itself would (`h2`, `http/1.1`). Each call has its own TLS session
/// store.
pub fn client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_preconfigured_tls(skwod_tls::client_config(skwod_tls::ALPN_HTTP2_AND_1))
        .redirect(reqwest::redirect::Policy::none())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A redirect is answered back to the caller as it is; where it points is never requested.
    #[tokio::test]
    async fn a_redirect_is_never_followed() {
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        let app = axum::Router::new()
            .route("/start", axum::routing::post(|| async { (axum::http::StatusCode::TEMPORARY_REDIRECT, [("location", "/elsewhere")]) }))
            .route("/elsewhere", axum::routing::any(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                async { "followed" }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = super::client().no_proxy().build().unwrap();
        let res = http.post(format!("http://{addr}/start")).body("secret body").send().await.unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "the redirect's target was never requested");
    }

    /// Outgoing HTTPS offers the hybrid post-quantum group first, and h2 + http/1.1: a local TLS
    /// server reads the ClientHello (and then refuses; no certificate is needed).
    #[tokio::test]
    async fn https_offers_the_hybrid_group_and_h2() {
        use rustls::server::{ClientHello, ResolvesServerCert};
        use rustls::sign::CertifiedKey;
        type Hello = (Vec<rustls::NamedGroup>, Vec<Vec<u8>>);
        #[derive(Debug, Default)]
        struct Recorder(std::sync::Mutex<Option<Hello>>);
        impl ResolvesServerCert for Recorder {
            fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
                let groups = hello.named_groups().unwrap_or_default().to_vec();
                let alpn = hello.alpn().map(|a| a.map(<[u8]>::to_vec).collect()).unwrap_or_default();
                *self.0.lock().unwrap() = Some((groups, alpn));
                None
            }
        }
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
        let http = super::client().no_proxy().build().unwrap();
        assert!(http.get(format!("https://localhost:{}/", addr.port())).send().await.is_err(), "refused: no certificate");
        server.await.unwrap();
        let (groups, alpn) = rec.0.lock().unwrap().take().expect("a ClientHello arrived");
        assert_eq!(groups.first(), Some(&skwod_tls::POST_QUANTUM_GROUP));
        assert!(groups.contains(&rustls::NamedGroup::X25519), "classical fallback offered");
        assert_eq!(alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    /// No other way to make a client is used in the server's code (tests may).
    #[test]
    fn every_outgoing_client_starts_here() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if !name.ends_with(".rs") || name == "outbound.rs" || name == "tests.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            // Only the code before a file's own test module.
            let code = text.split("#[cfg(test)]\nmod tests").next().unwrap_or(&text);
            for (i, line) in code.lines().enumerate() {
                if ["reqwest::Client::new(", "reqwest::Client::builder(", "reqwest::get(", "ClientBuilder::new("].iter().any(|p| line.contains(p)) {
                    offenders.push(format!("{name}:{}: {}", i + 1, line.trim()));
                }
            }
        }
        assert!(offenders.is_empty(), "build HTTP clients with outbound::client():\n{}", offenders.join("\n"));
    }
}
