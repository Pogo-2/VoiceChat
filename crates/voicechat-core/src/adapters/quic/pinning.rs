//! Certificate pinning for the relay (issue #6).
//!
//! The relay uses a self-signed certificate, so no certificate authority can
//! vouch for it. Instead the relay keeps one certificate across restarts
//! ([`RelayIdentity::load_or_create`]) and logs its SHA-256 fingerprint, and a
//! client given that fingerprint ([`PinnedRelay`]) refuses any other
//! certificate. That stops someone on the network path from posing as the
//! relay and handing out their own public keys.

use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};

/// SHA-256 of a DER certificate.
pub fn fingerprint(cert_der: &[u8]) -> [u8; 32] {
    Sha256::digest(cert_der).into()
}

/// A fingerprint as 64 lowercase hex digits (what the relay logs).
pub fn fingerprint_hex(cert_der: &[u8]) -> String {
    fingerprint(cert_der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Parse a fingerprint: 64 hex digits, case-insensitive, optionally prefixed
/// `sha256:` and with `:` or spaces between bytes.
pub fn parse_fingerprint(s: &str) -> anyhow::Result<[u8; 32]> {
    let s = s.trim();
    let s = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .unwrap_or(s);
    let hex: String = s
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("expected a SHA-256 fingerprint (64 hex digits), got {s:?}");
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

/// The relay's TLS identity: a self-signed certificate and its private key.
pub struct RelayIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

impl RelayIdentity {
    const CERT_FILE: &'static str = "relay-cert.der";
    const KEY_FILE: &'static str = "relay-key.der";

    /// A fresh identity (a new certificate every time).
    pub fn generate() -> anyhow::Result<Self> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        Ok(Self {
            cert_der: cert.cert.der().to_vec(),
            key_der: cert.key_pair.serialize_der(),
        })
    }

    /// Load the identity saved in `dir`, or create and save one, so the
    /// fingerprint clients pin stays the same across restarts.
    pub fn load_or_create(dir: &Path) -> anyhow::Result<Self> {
        let (cert_path, key_path) = (dir.join(Self::CERT_FILE), dir.join(Self::KEY_FILE));
        if cert_path.exists() && key_path.exists() {
            return Ok(Self {
                cert_der: std::fs::read(&cert_path)?,
                key_der: std::fs::read(&key_path)?,
            });
        }
        let identity = Self::generate()?;
        std::fs::create_dir_all(dir)?;
        std::fs::write(&cert_path, &identity.cert_der)?;
        write_private(&key_path, &identity.key_der)?;
        Ok(identity)
    }

    /// The fingerprint clients pin (64 hex digits).
    pub fn fingerprint(&self) -> String {
        fingerprint_hex(&self.cert_der)
    }
}

/// Write a private key readable only by its owner (on Unix).
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}

/// Accepts exactly one server certificate, identified by its SHA-256
/// fingerprint, and still checks the handshake signature against it, so
/// only the holder of the matching private key can complete the handshake.
#[derive(Debug)]
pub struct PinnedRelay {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl PinnedRelay {
    pub fn new(pin: [u8; 32], provider: Arc<CryptoProvider>) -> Self {
        Self { pin, provider }
    }
}

impl ServerCertVerifier for PinnedRelay {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if fingerprint(end_entity.as_ref()) == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_round_trip_in_the_usual_spellings() {
        let id = RelayIdentity::generate().unwrap();
        let hex = id.fingerprint();
        assert_eq!(hex.len(), 64);
        let want = fingerprint(&id.cert_der);
        assert_eq!(parse_fingerprint(&hex).unwrap(), want);
        assert_eq!(parse_fingerprint(&hex.to_uppercase()).unwrap(), want);
        let colons: Vec<String> = want.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(
            parse_fingerprint(&format!("SHA256:{}", colons.join(":"))).unwrap(),
            want
        );
        assert!(parse_fingerprint("abc").is_err());
        assert!(parse_fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn the_saved_identity_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("vc-relay-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = RelayIdentity::load_or_create(&dir).unwrap();
        let again = RelayIdentity::load_or_create(&dir).unwrap();
        assert_eq!(first.fingerprint(), again.fingerprint());
        assert_eq!(first.key_der, again.key_der);
        std::fs::remove_dir_all(&dir).ok();
    }
}
