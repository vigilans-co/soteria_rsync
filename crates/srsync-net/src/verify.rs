use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

use crate::identity::{Fingerprint, KeyAlgorithm};
use crate::trust::{AuthorizedKeys, MinIdentity};

pub trait TrustPolicy: Send + Sync + std::fmt::Debug + 'static {
    fn is_trusted(&self, fp: &Fingerprint, alg: KeyAlgorithm) -> bool;
}

/// Strict pinning by fingerprint.
#[derive(Debug)]
pub struct PinSet(pub Vec<[u8; 32]>);

impl TrustPolicy for PinSet {
    fn is_trusted(&self, fp: &Fingerprint, _alg: KeyAlgorithm) -> bool {
        self.0.iter().any(|p| p == &fp.0)
    }
}

/// Trust on first use: accept any valid ML-DSA-65/Ed25519 key during handshake and record it.
/// The caller MUST read `seen` and obtain consent before sending any application data.
#[derive(Debug, Default)]
pub struct Tofu {
    pub seen: Mutex<Option<(Fingerprint, KeyAlgorithm)>>,
}

impl Tofu {
    pub fn recorded(&self) -> Option<(Fingerprint, KeyAlgorithm)> {
        self.seen.lock().ok().and_then(|g| *g)
    }
}

impl TrustPolicy for Tofu {
    fn is_trusted(&self, fp: &Fingerprint, alg: KeyAlgorithm) -> bool {
        if let Ok(mut g) = self.seen.lock() {
            *g = Some((*fp, alg));
        }
        true
    }
}

/// Daemon policy backed by atomically reloadable `AuthorizedKeys` and `MinIdentity` (§5.5).
#[derive(Debug)]
pub struct AuthorizedPolicy {
    keys: Arc<RwLock<Arc<AuthorizedKeys>>>,
    min_identity: Arc<RwLock<MinIdentity>>,
}

impl AuthorizedPolicy {
    pub fn new(
        keys: Arc<RwLock<Arc<AuthorizedKeys>>>,
        min_identity: Arc<RwLock<MinIdentity>>,
    ) -> Self {
        Self { keys, min_identity }
    }
}

impl TrustPolicy for AuthorizedPolicy {
    fn is_trusted(&self, fp: &Fingerprint, alg: KeyAlgorithm) -> bool {
        let min = self.min_identity.read().map(|g| *g).unwrap_or_default();
        if !min.allows(alg) {
            audit_authorization_rejection("identity algorithm below configured minimum");
            return false;
        }
        let Ok(guard) = self.keys.read() else {
            return false;
        };
        match guard.lookup(fp) {
            Some(entry) if entry.algorithm == alg && !entry.is_expired_at(SystemTime::now()) => {
                true
            }
            Some(entry) if entry.is_expired_at(SystemTime::now()) => {
                audit_authorization_rejection("client key expired");
                false
            }
            _ => {
                audit_authorization_rejection("client key is not authorized");
                false
            }
        }
    }
}

fn audit_authorization_rejection(reason: &'static str) {
    static LAST_AUDIT_SECOND: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let last = LAST_AUDIT_SECOND.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 1
        && LAST_AUDIT_SECOND
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(target: "srsync::audit", reason, "client authorization rejected");
    }
}

/// Client host verification policy: either pinned (known_hosts / --host-fingerprint) or TOFU.
/// Always records the server's presented `(Fingerprint, KeyAlgorithm)` so mismatches can report both.
#[derive(Debug)]
pub struct HostTrust {
    pinned: Option<Vec<(Option<KeyAlgorithm>, Fingerprint)>>,
    seen: Mutex<Option<(Fingerprint, KeyAlgorithm)>>,
    require_pq: bool,
}

impl HostTrust {
    pub fn pinned_entries(entries: Vec<(KeyAlgorithm, Fingerprint)>) -> Self {
        Self {
            pinned: Some(entries.into_iter().map(|(a, f)| (Some(a), f)).collect()),
            seen: Mutex::new(None),
            require_pq: false,
        }
    }

    pub fn pinned_fingerprint(fp: Fingerprint) -> Self {
        Self {
            pinned: Some(vec![(None, fp)]),
            seen: Mutex::new(None),
            require_pq: false,
        }
    }

    pub fn tofu() -> Self {
        Self {
            pinned: None,
            seen: Mutex::new(None),
            require_pq: false,
        }
    }

    pub fn with_require_pq(mut self, require_pq: bool) -> Self {
        self.require_pq = require_pq;
        self
    }

    pub fn is_pinned(&self) -> bool {
        self.pinned.is_some()
    }

    pub fn recorded(&self) -> Option<(Fingerprint, KeyAlgorithm)> {
        self.seen.lock().ok().and_then(|g| *g)
    }

    pub fn expected_display(&self) -> String {
        match &self.pinned {
            Some(list) => list
                .iter()
                .map(|(_, f)| f.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            None => "(none)".to_string(),
        }
    }
}

impl TrustPolicy for HostTrust {
    fn is_trusted(&self, fp: &Fingerprint, alg: KeyAlgorithm) -> bool {
        if let Ok(mut g) = self.seen.lock() {
            *g = Some((*fp, alg));
        }
        if self.require_pq && alg != KeyAlgorithm::MlDsa65 {
            return false;
        }
        match &self.pinned {
            Some(list) => list.iter().any(|(opt_alg, expected_fp)| {
                expected_fp == fp && opt_alg.is_none_or(|a| a == alg)
            }),
            None => true,
        }
    }
}

#[derive(Debug)]
pub struct PinnedVerifier<P> {
    policy: Arc<P>,
    algs: WebPkiSupportedAlgorithms,
}

impl<P: TrustPolicy> PinnedVerifier<P> {
    pub fn new(policy: Arc<P>, provider: &CryptoProvider) -> Arc<Self> {
        Arc::new(Self {
            policy,
            algs: provider.signature_verification_algorithms,
        })
    }

    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let (fp, alg) = Fingerprint::cert_info(cert)?;
        if self.policy.is_trusted(&fp, alg) {
            Ok(())
        } else {
            // Sent to the peer as TLS alert 49 (access_denied); see §5.7.
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }
}

impl<P: TrustPolicy> ServerCertVerifier for PinnedVerifier<P> {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

impl<P: TrustPolicy> ClientCertVerifier for PinnedVerifier<P> {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}
