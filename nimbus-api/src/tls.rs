// =============================================================================
// HTTPS listener for the API / web panel
// =============================================================================
// Serves the same router over TLS on every `NNNNos` port in
// `webserver.ports`, using the PEM certificate and key from
// `webserver.tls-cert` / `webserver.tls-key`. Handshakes run in their own
// tasks (bounded, with a timeout) so a slow or hostile client cannot stall
// the accept loop.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_HANDSHAKES: usize = 64;

/// Uppercase hex SHA-256 of a DER certificate (what the collector pins).
pub fn fingerprint_sha256(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for b in Sha256::digest(der).iter() {
        let _ = write!(hex, "{b:02X}");
    }
    hex
}

/// Build a rustls server config from PEM files. Also returns the SHA-256
/// fingerprint of the leaf certificate.
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> Result<(rustls::ServerConfig, String), String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("cannot read certificate {}: {:?}", cert_path.display(), e))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("cannot parse certificate {}: {:?}", cert_path.display(), e))?;
    if certs.is_empty() {
        return Err(format!("no certificate found in {}", cert_path.display()));
    }
    let fingerprint = fingerprint_sha256(certs[0].as_ref());
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("cannot read private key {}: {:?}", key_path.display(), e))?;
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid certificate/key pair: {}", e))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((config, fingerprint))
}

/// A TLS listener usable with `axum::serve`.
pub struct TlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local: SocketAddr,
}

impl TlsListener {
    /// Start accepting TCP connections and completing TLS handshakes.
    pub fn spawn(tcp: TcpListener, config: Arc<rustls::ServerConfig>) -> std::io::Result<Self> {
        let local = tcp.local_addr()?;
        let acceptor = TlsAcceptor::from(config);
        let (tx, rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let permits = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));

        tokio::spawn(async move {
            loop {
                let (stream, peer) = match tcp.accept().await {
                    Ok(conn) => conn,
                    Err(e) => {
                        tracing::debug!("TLS accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if tx.is_closed() {
                    break; // server stopped
                }
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    tracing::debug!("Too many pending TLS handshakes; dropping {}", peer);
                    continue;
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => {
                            let _ = tx.send((tls, peer)).await;
                        }
                        Ok(Err(e)) => tracing::debug!("TLS handshake with {} failed: {}", peer, e),
                        Err(_) => tracing::debug!("TLS handshake with {} timed out", peer),
                    }
                });
            }
        });

        Ok(Self { rx, local })
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(conn) => conn,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_files_are_reported() {
        let err = load_server_config(Path::new("/nonexistent/cert.pem"), Path::new("/nonexistent/key.pem"))
            .unwrap_err();
        assert!(err.contains("certificate"), "unexpected error: {err}");
    }

    #[test]
    fn fingerprint_is_uppercase_sha256_hex() {
        // SHA-256("abc")
        assert_eq!(
            fingerprint_sha256(b"abc"),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        );
    }
}
