use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use base64::Engine;
use rustix::fs::{Mode, OFlags, RawMode};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use crate::error::NetError;

pub const OID_ED25519: &str = "1.3.101.112";
pub const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    MlDsa65,
    Ed25519,
}

impl KeyAlgorithm {
    pub fn pub_tag(self) -> &'static str {
        match self {
            Self::MlDsa65 => "srsync-ml-dsa-65",
            Self::Ed25519 => "srsync-ed25519",
        }
    }

    pub fn from_pub_tag(tag: &str) -> Option<Self> {
        match tag {
            "srsync-ml-dsa-65" => Some(Self::MlDsa65),
            "srsync-ed25519" => Some(Self::Ed25519),
            _ => None,
        }
    }

    pub fn cli_name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::Ed25519 => "ed25519",
        }
    }

    pub fn from_oid_str(oid: &str) -> Option<Self> {
        match oid {
            OID_ML_DSA_65 => Some(Self::MlDsa65),
            OID_ED25519 => Some(Self::Ed25519),
            _ => None,
        }
    }
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.cli_name())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    pub fn of_spki(spki_der: &[u8]) -> Self {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, spki_der);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        Self(out)
    }

    pub fn of_cert(cert: &CertificateDer<'_>) -> Result<Self, rustls::Error> {
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        Ok(Self::of_spki(parsed.public_key().raw))
    }

    pub fn cert_info(cert: &CertificateDer<'_>) -> Result<(Self, KeyAlgorithm), rustls::Error> {
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let spki = parsed.public_key();
        let oid = spki.algorithm.algorithm.to_id_string();
        let alg = KeyAlgorithm::from_oid_str(&oid).ok_or(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ))?;
        Ok((Self::of_spki(spki.raw), alg))
    }

    pub fn parse(s: &str) -> Result<Self, NetError> {
        let b64 = s
            .strip_prefix("SHA256:")
            .ok_or_else(|| NetError::Key(format!("fingerprint must start with 'SHA256:': {s}")))?
            .replace('-', "");
        let raw = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(&b64)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&b64))
            .map_err(|e| NetError::Key(format!("invalid base64 fingerprint: {e}")))?;
        if raw.len() != 32 {
            return Err(NetError::Key(format!(
                "fingerprint must decode to 32 bytes, got {}",
                raw.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }

    pub fn short(&self) -> String {
        let full = self.to_string();
        if full.len() > 16 {
            format!("{}…", &full[..16])
        } else {
            full
        }
    }

    pub fn grouped(&self) -> String {
        let fingerprint = self.to_string();
        let Some(value) = fingerprint.strip_prefix("SHA256:") else {
            return fingerprint;
        };
        format!(
            "SHA256:{}",
            value
                .as_bytes()
                .chunks(4)
                .map(std::str::from_utf8)
                .collect::<Result<Vec<_>, _>>()
                .map(|groups| groups.join("-"))
                .unwrap_or_else(|_| value.to_string())
        )
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(self.0)
        )
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

pub struct Identity {
    pub algorithm: KeyAlgorithm,
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
    pub spki_der: Vec<u8>,
    pkcs8_pem: Zeroizing<String>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

impl Identity {
    pub fn generate(algorithm: KeyAlgorithm) -> Result<Self, NetError> {
        let alg = match algorithm {
            KeyAlgorithm::Ed25519 => &rcgen::PKCS_ED25519,
            KeyAlgorithm::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
        };
        let kp = rcgen::KeyPair::generate_for(alg)
            .map_err(|e| NetError::Key(format!("key generation failed: {e}")))?;
        Self::from_key_pair(algorithm, kp)
    }

    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, NetError> {
        let key_pair = rcgen::KeyPair::from_pem(pem)
            .map_err(|e| NetError::Key(format!("invalid PKCS#8 PEM key: {e}")))?;
        let algorithm = if key_pair.algorithm() == &rcgen::PKCS_ED25519 {
            KeyAlgorithm::Ed25519
        } else if key_pair.algorithm() == &rcgen::PKCS_ML_DSA_65 {
            KeyAlgorithm::MlDsa65
        } else {
            return Err(NetError::Key("unsupported identity key algorithm".into()));
        };
        Self::from_key_pair(algorithm, key_pair)
    }

    fn from_key_pair(algorithm: KeyAlgorithm, key_pair: rcgen::KeyPair) -> Result<Self, NetError> {
        let params = rcgen::CertificateParams::new(vec!["srsync".to_string()])
            .map_err(|e| NetError::Key(format!("cert params error: {e}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| NetError::Key(format!("self-signed cert failed: {e}")))?
            .der()
            .clone();
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())
            .map_err(|e| NetError::Key(format!("self-signed cert parse failed: {e}")))?;
        let spki_der = parsed.public_key().raw.to_vec();
        Ok(Self {
            algorithm,
            cert,
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
            spki_der,
            pkcs8_pem: Zeroizing::new(key_pair.serialize_pem()),
        })
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_spki(&self.spki_der)
    }

    pub fn public_line(&self, name: &str) -> String {
        format!(
            "{} {} {}",
            self.algorithm.pub_tag(),
            self.fingerprint(),
            name
        )
    }

    pub fn pkcs8_pem(&self) -> &str {
        &self.pkcs8_pem
    }

    /// Load private key from file, refusing if accessible by group or others (§5.2, §5.9).
    pub fn load_file(path: &Path) -> Result<Self, NetError> {
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(NetError::InsecurePermissions {
                path: path.to_path_buf(),
                reason: format!(
                    "private key has mode {mode:04o}; must not be accessible by group or others (run: chmod 0600 {})",
                    path.display()
                ),
            });
        }
        let mut pem = Zeroizing::new(String::new());
        std::io::Read::read_to_string(&mut file, &mut pem)?;
        Self::from_pkcs8_pem(&pem)
    }

    /// Save private key with mode `0600` using `O_CREAT|O_EXCL` (unless `force` is true),
    /// plus companion `.pub` file.
    pub fn save_keypair(
        &self,
        key_path: &Path,
        name: &str,
        force: bool,
    ) -> Result<std::path::PathBuf, NetError> {
        validate_key_name(name)?;
        if let Some(parent) = key_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if force && key_path.exists() {
            fs::remove_file(key_path)?;
        }
        let fd = rustix::fs::open(
            key_path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600 as RawMode),
        )
        .map_err(|e| {
            if e == rustix::io::Errno::EXIST {
                NetError::Key(format!(
                    "key file already exists: {} (use --force to overwrite)",
                    key_path.display()
                ))
            } else {
                NetError::Io(e.into())
            }
        })?;
        let mut f = File::from(fd);
        f.write_all(self.pkcs8_pem.as_bytes())?;
        f.sync_all()?;

        let pub_path = pub_path_for(key_path);
        let pub_line = format!("{}\n", self.public_line(name));
        fs::write(&pub_path, pub_line)?;
        Ok(pub_path)
    }
}

pub fn pub_path_for(key_path: &Path) -> std::path::PathBuf {
    let mut p = key_path.to_path_buf();
    p.set_extension("pub");
    p
}

/// Key name matches `[A-Za-z0-9._@+-]{1,64}` (§5.2).
pub fn validate_key_name(name: &str) -> Result<(), NetError> {
    let b = name.as_bytes();
    let ok = (1..=64).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'@' | b'+' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(NetError::Key(format!(
            "invalid key name {name:?}: must match [A-Za-z0-9._@+-]{{1,64}}"
        )))
    }
}

pub fn default_key_name() -> String {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "user".to_string());
    let host = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    let raw = format!("{user}@{host}");
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '+' | '-'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "srsync-user".to_string()
    } else {
        cleaned
    }
}
