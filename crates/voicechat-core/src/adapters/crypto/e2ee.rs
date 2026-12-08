//! E2EE keystore adapter: sender key management + AEAD media encrypt/decrypt.
//!
//! Implements the [`E2eeKeystore`] port trait.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, TryKeyInit};
use ml_kem::MlKem768;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use crate::application::ports::E2eeKeystore;
use crate::domain::identity::{
    Ed25519PublicKey, KeyFingerprint, MlKemPublicKey, PeerId, SenderKeyId, SenderSecret,
    X25519PublicKey,
};
use crate::domain::media::MediaHeader;

use super::identity::IdentityKeyPair;

// ---------------------------------------------------------------------------
// Sealed sender keys: format and key derivation
// ---------------------------------------------------------------------------

/// ML-KEM-768 encapsulation (public) key.
type MlKemEncapsulationKey = <MlKem768 as Kem>::EncapsulationKey;

/// Version byte of the sealed-key format. 2 = hybrid X25519 + ML-KEM-768
/// (1, X25519 only, is no longer accepted).
const SEAL_VERSION: u8 = 2;
/// ML-KEM-768 ciphertext size (FIPS 203).
const MLKEM_CT_LEN: usize = 1088;
/// version (1) + ephemeral X25519 key (32) + ML-KEM ciphertext + sealed secret (32) + tag (16).
const SEALED_LEN: usize = 1 + 32 + MLKEM_CT_LEN + 32 + 16;

/// Derive the key that seals a sender secret from both shared secrets.
///
/// SHA-256 over a domain label, both shared secrets and every public value
/// in the exchange (like the X-Wing hybrid KEM combiner), so the key is only
/// recoverable by someone holding both secrets, and is bound to this exact
/// exchange.
fn combine_shared_secrets(
    x25519_shared: &[u8],
    mlkem_shared: &[u8],
    eph_x25519_pub: &[u8],
    recipient_x25519_pub: &[u8],
    mlkem_ct: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"voicechat/sealed-sender-key/v2/x25519+mlkem768");
    h.update(mlkem_shared);
    h.update(x25519_shared);
    h.update(eph_x25519_pub);
    h.update(recipient_x25519_pub);
    h.update(mlkem_ct);
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Keystore implementation
// ---------------------------------------------------------------------------

/// Concrete [`E2eeKeystore`] backed by in-memory storage.
pub struct InMemoryE2eeKeystore {
    identity: IdentityKeyPair,
    /// Counter for generating sender key IDs.
    next_key_id: AtomicU32,
    /// Peer sender keys: (peer_id, sender_key_id) -> SenderSecret.
    /// Keeps last K keys per peer for handling reordered packets.
    peer_keys: Mutex<HashMap<(u64, u32), SenderSecret>>,
}

impl InMemoryE2eeKeystore {
    pub fn new(identity: IdentityKeyPair) -> Self {
        Self {
            identity,
            next_key_id: AtomicU32::new(1),
            peer_keys: Mutex::new(HashMap::new()),
        }
    }
}

impl E2eeKeystore for InMemoryE2eeKeystore {
    // -- Identity --

    fn our_ed25519_pub(&self) -> Ed25519PublicKey {
        self.identity.ed25519_pub_domain()
    }

    fn our_x25519_pub(&self) -> X25519PublicKey {
        self.identity.x25519_pub_domain()
    }

    fn fingerprint(
        &self,
        ed25519_pub: &Ed25519PublicKey,
        x25519_pub: &X25519PublicKey,
    ) -> KeyFingerprint {
        IdentityKeyPair::compute_fingerprint(ed25519_pub, x25519_pub)
    }

    // -- Sender key management --

    fn generate_sender_key(&self) -> (SenderKeyId, SenderSecret) {
        let id = SenderKeyId(self.next_key_id.fetch_add(1, Ordering::Relaxed));
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        (id, SenderSecret(secret))
    }

    fn our_mlkem_pub(&self) -> MlKemPublicKey {
        self.identity.mlkem_pub_domain()
    }

    fn seal_sender_secret(
        &self,
        recipient_x25519_pub: &X25519PublicKey,
        recipient_mlkem_pub: &MlKemPublicKey,
        secret: &SenderSecret,
    ) -> anyhow::Result<Vec<u8>> {
        // Hybrid "sealed box": ephemeral X25519 + ML-KEM-768, then ChaCha20-Poly1305.
        // An attacker has to break both X25519 and ML-KEM to recover the key,
        // so calls recorded today stay private against a future quantum computer.

        // 1. Classical half: ephemeral X25519 with the recipient's static key.
        let eph_secret = X25519Secret::random_from_rng(rand::thread_rng());
        let eph_public = X25519Public::from(&eph_secret);
        let recipient_pub = X25519Public::from(recipient_x25519_pub.0);
        let x25519_shared = eph_secret.diffie_hellman(&recipient_pub);

        // 2. Post-quantum half: encapsulate to the recipient's ML-KEM-768 key.
        let ek = MlKemEncapsulationKey::new_from_slice(&recipient_mlkem_pub.0)
            .map_err(|_| anyhow::anyhow!("Invalid ML-KEM-768 public key"))?;
        let (mlkem_ct, mlkem_shared) = ek.encapsulate();

        // 3. One symmetric key from both shared secrets and the full transcript.
        let sym_key = combine_shared_secrets(
            x25519_shared.as_bytes(),
            mlkem_shared.as_slice(),
            eph_public.as_bytes(),
            &recipient_x25519_pub.0,
            mlkem_ct.as_slice(),
        );

        // 4. Encrypt the sender secret. A zero nonce is fine: the key is fresh for every seal.
        let cipher = ChaCha20Poly1305::new_from_slice(&sym_key)?;
        let ciphertext = cipher
            .encrypt(&Nonce::default(), secret.0.as_slice())
            .map_err(|e| anyhow::anyhow!("AEAD seal error: {e}"))?;

        // 5. version || ephemeral X25519 public key || ML-KEM ciphertext || AEAD ciphertext
        let mut sealed = Vec::with_capacity(SEALED_LEN);
        sealed.push(SEAL_VERSION);
        sealed.extend_from_slice(eph_public.as_bytes());
        sealed.extend_from_slice(mlkem_ct.as_slice());
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    fn unseal_sender_secret(&self, sealed: &[u8]) -> anyhow::Result<SenderSecret> {
        // Only the hybrid format is accepted, so a peer can't downgrade a seal
        // to classical-only.
        if sealed.len() != SEALED_LEN {
            anyhow::bail!("Sealed key has the wrong length ({} bytes)", sealed.len());
        }
        if sealed[0] != SEAL_VERSION {
            anyhow::bail!("Unsupported sealed key version {}", sealed[0]);
        }
        let (eph_pub_bytes, rest) = sealed[1..].split_at(32);
        let (mlkem_ct, ciphertext) = rest.split_at(MLKEM_CT_LEN);

        // 1. Classical half.
        let mut eph = [0u8; 32];
        eph.copy_from_slice(eph_pub_bytes);
        let x25519_shared = self
            .identity
            .x25519_secret
            .diffie_hellman(&X25519Public::from(eph));

        // 2. Post-quantum half. ML-KEM decapsulation never fails on a
        //    well-formed ciphertext (implicit rejection): a tampered one gives
        //    a random key, and the AEAD check below fails.
        let mlkem_shared = self
            .identity
            .mlkem_secret
            .decapsulate_slice(mlkem_ct)
            .map_err(|_| anyhow::anyhow!("Malformed ML-KEM ciphertext"))?;

        // 3. Same combiner as the sender.
        let sym_key = combine_shared_secrets(
            x25519_shared.as_bytes(),
            mlkem_shared.as_slice(),
            &eph,
            self.identity.x25519_public.as_bytes(),
            mlkem_ct,
        );

        // 4. Decrypt.
        let cipher = ChaCha20Poly1305::new_from_slice(&sym_key)?;
        let plaintext = cipher
            .decrypt(&Nonce::default(), ciphertext)
            .map_err(|e| anyhow::anyhow!("AEAD unseal error: {e}"))?;

        if plaintext.len() != 32 {
            anyhow::bail!("Unsealed secret has wrong length: {}", plaintext.len());
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&plaintext);
        Ok(SenderSecret(secret))
    }

    fn store_peer_sender_key(&self, peer_id: PeerId, key_id: SenderKeyId, secret: SenderSecret) {
        let mut keys = self.peer_keys.lock().unwrap();
        keys.insert((peer_id.0, key_id.0), secret);

        // Evict old keys if we keep too many per peer (keep last 5)
        let peer_entries: Vec<u32> = keys
            .keys()
            .filter(|(p, _)| *p == peer_id.0)
            .map(|(_, k)| *k)
            .collect();
        if peer_entries.len() > 5 {
            let mut sorted = peer_entries;
            sorted.sort();
            for old_kid in &sorted[..sorted.len() - 5] {
                keys.remove(&(peer_id.0, *old_kid));
            }
        }
    }

    fn get_peer_sender_key(&self, peer_id: PeerId, key_id: SenderKeyId) -> Option<SenderSecret> {
        let keys = self.peer_keys.lock().unwrap();
        keys.get(&(peer_id.0, key_id.0)).cloned()
    }

    // -- Media AEAD --

    fn encrypt_media(
        &self,
        secret: &SenderSecret,
        header: &MediaHeader,
        plaintext: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new_from_slice(&secret.0)?;
        let nonce = derive_media_nonce(header);
        let aad = header.to_bytes();

        // Use encrypt_in_place_detached for AAD support isn't directly available
        // in the simple API; use the lower-level approach.
        use chacha20poly1305::aead::Payload;
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| anyhow::anyhow!("Media encrypt error: {e}"))?;

        Ok(ciphertext)
    }

    fn decrypt_media(
        &self,
        secret: &SenderSecret,
        header: &MediaHeader,
        ciphertext: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new_from_slice(&secret.0)?;
        let nonce = derive_media_nonce(header);
        let aad = header.to_bytes();

        use chacha20poly1305::aead::Payload;
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|e| anyhow::anyhow!("Media decrypt error: {e}"))?;

        Ok(plaintext)
    }
}

// ---------------------------------------------------------------------------
// Nonce derivation
// ---------------------------------------------------------------------------

/// Derive a 96-bit (12-byte) nonce from header fields:
/// `nonce = SHA256(room_id || sender_id || ssrc || seq || timestamp || nonce_salt)[..12]`
fn derive_media_nonce(header: &MediaHeader) -> Nonce {
    let mut hasher = Sha256::new();
    hasher.update(header.room_id.0.to_be_bytes());
    hasher.update(header.sender_id.0.to_be_bytes());
    hasher.update(header.ssrc.to_be_bytes());
    hasher.update(header.seq.to_be_bytes());
    hasher.update(header.timestamp.to_be_bytes());
    hasher.update(header.nonce_salt.to_be_bytes());
    let hash = hasher.finalize();

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&hash[..12]);
    Nonce::from(nonce_bytes)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_unseal_round_trip() {
        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();

        let alice_store = InMemoryE2eeKeystore::new(alice);
        let bob_store = InMemoryE2eeKeystore::new(bob);

        let (_key_id, secret) = alice_store.generate_sender_key();

        let sealed = alice_store
            .seal_sender_secret(
                &bob_store.our_x25519_pub(),
                &bob_store.our_mlkem_pub(),
                &secret,
            )
            .unwrap();
        assert_eq!(sealed.len(), SEALED_LEN);
        assert_eq!(sealed[0], SEAL_VERSION);

        let unsealed = bob_store.unseal_sender_secret(&sealed).unwrap();
        assert_eq!(secret.0, unsealed.0);
    }

    fn sealed_for_bob() -> (InMemoryE2eeKeystore, Vec<u8>) {
        let alice = InMemoryE2eeKeystore::new(IdentityKeyPair::generate());
        let bob = InMemoryE2eeKeystore::new(IdentityKeyPair::generate());
        let (_id, secret) = alice.generate_sender_key();
        let sealed = alice
            .seal_sender_secret(&bob.our_x25519_pub(), &bob.our_mlkem_pub(), &secret)
            .unwrap();
        (bob, sealed)
    }

    #[test]
    fn only_the_recipient_can_unseal() {
        let (_bob, sealed) = sealed_for_bob();
        let eve = InMemoryE2eeKeystore::new(IdentityKeyPair::generate());
        assert!(eve.unseal_sender_secret(&sealed).is_err());
    }

    #[test]
    fn breaking_one_half_is_not_enough() {
        // Someone who could solve X25519 (but not ML-KEM) learns the X25519
        // shared secret. Simulate the converse damage: a tampered ML-KEM
        // ciphertext changes the ML-KEM shared secret, and unsealing must
        // fail even though the X25519 half is untouched.
        let (bob, mut sealed) = sealed_for_bob();
        sealed[1 + 32 + 100] ^= 0x01;
        assert!(bob.unseal_sender_secret(&sealed).is_err());

        // And a tampered ephemeral X25519 key, with the ML-KEM half intact.
        let (bob, mut sealed) = sealed_for_bob();
        sealed[1 + 5] ^= 0x01;
        assert!(bob.unseal_sender_secret(&sealed).is_err());
    }

    #[test]
    fn rejects_classical_only_and_malformed_seals() {
        let (bob, sealed) = sealed_for_bob();
        // The old v1 format (ephemeral X25519 key + AEAD only) is refused,
        // so a peer can't downgrade to a seal without the post-quantum half.
        assert!(bob.unseal_sender_secret(&sealed[..32 + 48]).is_err());
        let mut wrong_version = sealed.clone();
        wrong_version[0] = 1;
        assert!(bob.unseal_sender_secret(&wrong_version).is_err());
        assert!(bob
            .unseal_sender_secret(&sealed[..sealed.len() - 1])
            .is_err());
    }

    #[test]
    fn rejects_an_invalid_mlkem_public_key() {
        let alice = InMemoryE2eeKeystore::new(IdentityKeyPair::generate());
        let bob = InMemoryE2eeKeystore::new(IdentityKeyPair::generate());
        let (_id, secret) = alice.generate_sender_key();
        let short = MlKemPublicKey(vec![0u8; 100]);
        assert!(alice
            .seal_sender_secret(&bob.our_x25519_pub(), &short, &secret)
            .is_err());
    }

    #[test]
    fn media_encrypt_decrypt_round_trip() {
        use crate::domain::identity::{PeerId, RoomId};
        use crate::domain::media::{MediaKind, MEDIA_MAGIC, MEDIA_VERSION};

        let identity = IdentityKeyPair::generate();
        let store = InMemoryE2eeKeystore::new(identity);

        let (key_id, secret) = store.generate_sender_key();

        let header = MediaHeader {
            magic: MEDIA_MAGIC,
            version: MEDIA_VERSION,
            room_id: RoomId(42),
            sender_id: PeerId(1),
            kind: MediaKind::Audio,
            ssrc: 100,
            seq: 0,
            timestamp: 960,
            sender_key_id: key_id,
            nonce_salt: 0x1234,
        };

        let plaintext = b"hello opus frame";
        let ciphertext = store.encrypt_media(&secret, &header, plaintext).unwrap();
        let decrypted = store.decrypt_media(&secret, &header, &ciphertext).unwrap();
        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }
}
