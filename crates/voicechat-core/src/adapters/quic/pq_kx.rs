//! Post-quantum TLS for the QUIC connection: the hybrid `X25519MLKEM768` key
//! exchange (IETF draft-ietf-tls-ecdhe-mlkem, the group browsers and
//! Cloudflare use), implemented in pure Rust on top of RustCrypto's `ml-kem`
//! and `x25519-dalek`.
//!
//! rustls' `ring` provider (chosen so the build needs no C toolchain) has no
//! post-quantum groups, and the usual route, `aws-lc-rs`, needs a C compiler.
//! This adds the one group we need to the `ring` provider instead.
//!
//! Wire format (TLS 1.3 only):
//! - client key share: ML-KEM-768 encapsulation key (1184) || X25519 public (32)
//! - server key share: ML-KEM-768 ciphertext (1088)        || X25519 public (32)
//! - shared secret:    ML-KEM shared secret (32)           || X25519 secret (32)
//!
//! An attacker has to break both ML-KEM and X25519 to learn the secret, so a
//! recording of today's handshake stays safe from a future quantum computer,
//! and from a surprise flaw in the new algorithm.

use std::sync::Arc;

use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::MlKem768;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

type EncapsulationKey = <MlKem768 as Kem>::EncapsulationKey;
type DecapsulationKey = <MlKem768 as Kem>::DecapsulationKey;

const MLKEM_EK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
/// Size of the client's key share.
pub const CLIENT_SHARE_LEN: usize = MLKEM_EK_LEN + X25519_LEN;
/// Size of the server's key share.
pub const SERVER_SHARE_LEN: usize = MLKEM_CT_LEN + X25519_LEN;

/// The `X25519MLKEM768` key exchange group (TLS code point 0x11ec).
#[derive(Debug)]
pub struct X25519MlKem768;

/// For putting in a `CryptoProvider`'s `kx_groups`.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

/// rustls' `ring` provider with `X25519MLKEM768` offered first. Plain X25519
/// and the other classical groups stay after it, as a fallback.
pub fn provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups.insert(0, X25519MLKEM768);
    Arc::new(provider)
}

fn invalid_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

/// X25519 with the peer's 32-byte public key, rejecting all-zero
/// (non-contributory) results from small-order points.
fn x25519(secret: &X25519Secret, peer: &[u8]) -> Result<[u8; 32], Error> {
    let peer: [u8; 32] = peer.try_into().map_err(|_| invalid_share())?;
    let shared = secret.diffie_hellman(&X25519Public::from(peer));
    if !shared.was_contributory() {
        return Err(invalid_share());
    }
    Ok(*shared.as_bytes())
}

fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

impl SupportedKxGroup for X25519MlKem768 {
    /// Client side: a fresh ML-KEM key pair and X25519 key, sent as our share.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
        let x_secret = X25519Secret::random_from_rng(rand::thread_rng());
        let x_public = X25519Public::from(&x_secret);
        let share = concat(&mlkem_ek.to_bytes(), x_public.as_bytes());
        Ok(Box::new(ClientKeyExchange {
            mlkem_dk,
            x_secret,
            share,
        }))
    }

    /// Server side: encapsulate to the client's ML-KEM key and do X25519, in
    /// one step (a KEM's reply depends on the client's share).
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(invalid_share());
        }
        let (ek_bytes, client_x) = client_share.split_at(MLKEM_EK_LEN);
        let ek = EncapsulationKey::new_from_slice(ek_bytes).map_err(|_| invalid_share())?;
        let (ciphertext, mlkem_shared) = ek.encapsulate();

        let x_secret = X25519Secret::random_from_rng(rand::thread_rng());
        let x_public = X25519Public::from(&x_secret);
        let x_shared = x25519(&x_secret, client_x)?;

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: concat(&ciphertext, x_public.as_bytes()),
            secret: SharedSecret::from(concat(&mlkem_shared, &x_shared).as_slice()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// The client's half-finished exchange, waiting for the server's share.
struct ClientKeyExchange {
    mlkem_dk: DecapsulationKey,
    x_secret: X25519Secret,
    share: Vec<u8>,
}

impl ActiveKeyExchange for ClientKeyExchange {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != SERVER_SHARE_LEN {
            return Err(invalid_share());
        }
        let (ciphertext, server_x) = server_share.split_at(MLKEM_CT_LEN);
        let mlkem_shared = self
            .mlkem_dk
            .decapsulate_slice(ciphertext)
            .map_err(|_| invalid_share())?;
        let x_shared = x25519(&self.x_secret, server_x)?;
        Ok(SharedSecret::from(
            concat(&mlkem_shared, &x_shared).as_slice(),
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_derive_the_same_secret() {
        let client = X25519MlKem768.start().unwrap();
        assert_eq!(client.pub_key().len(), CLIENT_SHARE_LEN);

        let server = X25519MlKem768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), SERVER_SHARE_LEN);
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);

        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(client_secret.secret_bytes().len(), 64);
    }

    #[test]
    fn rejects_malformed_or_degenerate_shares() {
        // Wrong lengths, both ways.
        assert!(X25519MlKem768.start_and_complete(&[0u8; 32]).is_err());
        let client = X25519MlKem768.start().unwrap();
        assert!(client.complete(&[0u8; SERVER_SHARE_LEN - 1]).is_err());

        // A valid ML-KEM key with an all-zero (small-order) X25519 point.
        let mut share = X25519MlKem768.start().unwrap().pub_key().to_vec();
        share[MLKEM_EK_LEN..].fill(0);
        assert!(X25519MlKem768.start_and_complete(&share).is_err());
    }

    #[test]
    fn tampering_with_either_half_breaks_agreement() {
        for flip_at in [10, MLKEM_CT_LEN + 5] {
            let client = X25519MlKem768.start().unwrap();
            let server = X25519MlKem768.start_and_complete(client.pub_key()).unwrap();
            let mut tampered = server.pub_key.clone();
            tampered[flip_at] ^= 0x01;
            // ML-KEM's implicit rejection gives a different secret rather
            // than an error; X25519 just gives a different point.
            if let Ok(secret) = client.complete(&tampered) {
                assert_ne!(secret.secret_bytes(), server.secret.secret_bytes());
            }
        }
    }

    /// A full TLS 1.3 handshake between rustls client and server using this
    /// provider (with real certificate checks), in memory: both negotiate
    /// X25519MLKEM768.
    #[test]
    fn a_real_handshake_negotiates_x25519mlkem768() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::{ClientConnection, RootCertStore, ServerConnection};

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

        let server_config = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut client = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();

        // Shuttle bytes until both sides finish the handshake.
        for _ in 0..10 {
            let mut buf = Vec::new();
            client.write_tls(&mut buf).unwrap();
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut buf = Vec::new();
            server.write_tls(&mut buf).unwrap();
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets().unwrap();
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        for group in [
            client.negotiated_key_exchange_group(),
            server.negotiated_key_exchange_group(),
        ] {
            assert_eq!(group.map(|g| g.name()), Some(NamedGroup::X25519MLKEM768));
        }
    }

    #[test]
    fn offered_first_and_only_for_tls13() {
        let provider = provider();
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(provider
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519));
        assert!(!X25519MlKem768.usable_for_version(ProtocolVersion::TLSv1_2));
    }
}
