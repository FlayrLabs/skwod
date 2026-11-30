//! Every HTTP request this server makes on its own (APNs, FCM, the push gateway, the call
//! server's checks and webhooks, music previews) starts from [`client`]: **no redirect is ever
//! followed**. reqwest follows up to ten by default, so an answer from a host — or from whoever
//! answers in its place — could send the request, with its body and its provider credentials
//! (APNs and FCM bearer tokens), to another host, or to an address this server must not reach on
//! anyone's say-so (its own network, cloud metadata). Code that wants to follow one does it by
//! hand, re-validating where it leads (`music.rs`).

/// A client builder that follows no redirect. The one way this server builds an HTTP client.
pub fn client() -> reqwest::ClientBuilder {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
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
