//! The post-quantum host proof: on every member connection, before the connection carries
//! anything else, the host proves it holds the server's post-quantum instance key, bound to
//! THIS connection.
//!
//! The member sends a fresh 32-byte nonce on a [`crate::wire::KIND_PQ_HOST`] stream. Both ends
//! compute the TLS exporter of the QUIC connection ([`EXPORTER_LABEL`], the nonce as context),
//! each from its own TLS session. The host signs (nonce, exporter, its node id) with its
//! post-quantum key; the member checks that signature and the key. Anything relaying the
//! connection holds a different TLS session on each side, so its exporters differ and the proof
//! does not verify.
//!
//! This crate only moves the bytes. What a proof must look like, which key it must be signed
//! by and what happens when it is missing is the caller's: [`HostProofCheck`] on the member
//! side, [`crate::HostBackend::pq_host_proof`] on the host side.

use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Connection;

use crate::wire;

/// TLS exporter label (RFC 8446 section 7.5). The same bytes as
/// `skwod_crypto::instance::PQ_HOST_EXPORTER_LABEL` (the server tests compare them).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-skwod-pq-host-v1";
/// Largest answer a member reads (a real one is about 6.9 KB).
pub const MAX_ANSWER: usize = 16 * 1024;
/// How long a member waits for the answer. An older host answers at once (it drops the stream).
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// What the member side decided about one connection's proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostProofVerdict {
    /// The proof verified: the connection may be used.
    Proven,
    /// The host offered no proof and the caller allows that (no post-quantum key pinned for
    /// this host): the connection may be used, and the caller shows the host as not
    /// post-quantum.
    NotOffered,
    /// Refuse the connection: a pinned key and no valid proof by it, or a proof that does not
    /// verify. Nothing is sent on it.
    Refused,
}

/// The member side's policy (the core implements it with `skwod-crypto`). `answer` is `None`
/// when the host sent nothing (an older host, or no answer in time).
pub trait HostProofCheck: Send + Sync + 'static {
    fn check(&self, nonce: &[u8; 32], exporter: &[u8; 32], host_node_id: &[u8; 32], answer: Option<&[u8]>) -> HostProofVerdict;
}

/// [`HostProofCheck`] as a [`crate::NetConfig`] field.
#[derive(Clone)]
pub struct HostProof(pub Arc<dyn HostProofCheck>);

impl std::fmt::Debug for HostProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostProof(..)")
    }
}

/// The exporter both ends compute for `nonce` on `conn`.
pub fn exporter(conn: &Connection, nonce: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, nonce).ok()?;
    Some(out)
}

/// Member side: ask for the proof on `conn` and let `check` decide.
pub(crate) async fn run(conn: &Connection, host_node_id: [u8; 32], check: &dyn HostProofCheck, deadline: tokio::time::Instant) -> HostProofVerdict {
    let nonce: [u8; 32] = rand::random();
    let Some(exporter) = exporter(conn, &nonce) else { return HostProofVerdict::Refused };
    let ask = async {
        let (mut send, mut recv) = conn.open_bi().await.ok()?;
        let mut frame = Vec::with_capacity(33);
        frame.push(wire::KIND_PQ_HOST);
        frame.extend_from_slice(&nonce);
        send.write_all(&frame).await.ok()?;
        send.finish().ok()?;
        recv.read_to_end(MAX_ANSWER).await.ok()
    };
    let answer = tokio::time::timeout_at(deadline.min(tokio::time::Instant::now() + ANSWER_TIMEOUT), ask).await.ok().flatten();
    check.check(&nonce, &exporter, &host_node_id, answer.as_deref().filter(|a| !a.is_empty()))
}

/// Host side: read the nonce, compute this connection's exporter, and answer with what the
/// backend signs (nothing when it has no post-quantum key).
pub(crate) async fn serve(backend: &Arc<dyn crate::HostBackend>, conn: &Connection, host_node_id: [u8; 32], mut send: iroh::endpoint::SendStream, mut recv: iroh::endpoint::RecvStream) {
    let mut nonce = [0u8; 32];
    if !matches!(tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut nonce)).await, Ok(Ok(()))) {
        return;
    }
    let Some(exporter) = exporter(conn, &nonce) else { return };
    if let Some(answer) = backend.pq_host_proof(nonce, exporter, host_node_id).await {
        let _ = send.write_all(&answer).await;
    }
    let _ = send.finish();
}
