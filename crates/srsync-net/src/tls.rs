use std::any::Any;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
pub use srsync_proto::ALPN;

use crate::error::NetError;
use crate::identity::{Fingerprint, Identity, KeyAlgorithm};
use crate::transport::{TransportTuning, transport_config};
use crate::verify::{PinnedVerifier, TrustPolicy};

/// TLS 1.3 only. Hybrid post-quantum key exchange only. AES-256-GCM preferred (§5.4).
pub fn crypto_provider() -> Arc<CryptoProvider> {
    use rustls::crypto::aws_lc_rs::cipher_suite::*;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Exactly one group: there is nothing to downgrade to.
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    // Reorder, never remove: quinn needs TLS13_AES_128_GCM_SHA256 for Initial packets (§4.2).
    provider.cipher_suites = vec![
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
        TLS13_AES_128_GCM_SHA256,
    ];
    Arc::new(provider)
}

pub fn server_config<P: TrustPolicy>(
    id: &Identity,
    authorized: Arc<P>,
    tuning: &TransportTuning,
) -> Result<quinn::ServerConfig, NetError> {
    let provider = crypto_provider();
    let verifier = PinnedVerifier::new(authorized, &provider);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![id.cert.clone()], id.key.clone_key())
        .map_err(|e| NetError::Tls(e.to_string()))?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0; // D5: no 0-RTT
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| NetError::Tls(e.to_string()))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(transport_config(tuning));
    Ok(cfg)
}

pub fn client_config<P: TrustPolicy>(
    id: &Identity,
    known_hosts: Arc<P>,
    tuning: &TransportTuning,
) -> Result<quinn::ClientConfig, NetError> {
    let provider = crypto_provider();
    let verifier = PinnedVerifier::new(known_hosts, &provider);
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![id.cert.clone()], id.key.clone_key())
        .map_err(|e| NetError::Tls(e.to_string()))?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false; // D5
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| NetError::Tls(e.to_string()))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(transport_config(tuning));
    Ok(cfg)
}

/// The authenticated peer's fingerprint and algorithm, available once handshake has completed.
pub fn peer_info(conn: &quinn::Connection) -> Result<(Fingerprint, KeyAlgorithm), NetError> {
    peer_info_from_identity(conn.peer_identity())
}

fn peer_info_from_identity(
    identity: Option<Box<dyn Any>>,
) -> Result<(Fingerprint, KeyAlgorithm), NetError> {
    let identity = identity.ok_or_else(|| NetError::Tls("peer presented no identity".into()))?;
    let certs = identity
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .map_err(|_| NetError::Tls("unexpected peer identity type".into()))?;
    let first = certs
        .first()
        .ok_or_else(|| NetError::Tls("empty certificate chain".into()))?;
    Fingerprint::cert_info(first).map_err(|e| NetError::Tls(e.to_string()))
}

pub fn peer_fingerprint(conn: &quinn::Connection) -> Result<Fingerprint, NetError> {
    Ok(peer_info(conn)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_identity_errors_are_reported_for_invalid_identity_values() {
        assert!(matches!(
            peer_info_from_identity(None),
            Err(NetError::Tls(message)) if message == "peer presented no identity"
        ));
        assert!(matches!(
            peer_info_from_identity(Some(Box::new(7_u8))),
            Err(NetError::Tls(message)) if message == "unexpected peer identity type"
        ));
        assert!(matches!(
            peer_info_from_identity(Some(Box::new(Vec::<
                rustls::pki_types::CertificateDer<'static>,
            >::new()))),
            Err(NetError::Tls(message)) if message == "empty certificate chain"
        ));
        assert!(matches!(
            peer_info_from_identity(Some(Box::new(vec![
                rustls::pki_types::CertificateDer::from(vec![0]),
            ]))),
            Err(NetError::Tls(_))
        ));
    }
}
