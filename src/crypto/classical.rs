//! Classical cryptography module: X25519 key exchange + AES-256-GCM.
//!
//! This module provides the classical encryption layer used by non-PQC
//! nodes in the onion circuit. While vulnerable to quantum computers
//! running Shor's algorithm, X25519 remains the standard for performance-
//! critical applications and provides the "classical half" of the hybrid
//! scheme.
//!
//! ## Key Sizes
//! - X25519 public key:  32 bytes
//! - X25519 secret key:  32 bytes
//! - Shared secret:      32 bytes (fed into HKDF for AES key derivation)
//! - AES-256-GCM key:    32 bytes
//! - AES-256-GCM nonce:  12 bytes
//! - AES-256-GCM tag:    16 bytes

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

use crate::crypto::{AES_KEY_SIZE, AES_NONCE_SIZE};
use crate::error::{CryptoError, CryptoResult};

/// HKDF info string for deriving AES keys from X25519 shared secrets.
const HKDF_INFO_CLASSICAL: &[u8] = b"quantum-hybrid-onion-classical-v1";

/// A classical key pair for X25519 Diffie-Hellman key exchange.
///
/// Used by non-PQC nodes in the onion circuit. Each classical node
/// holds a static secret and publishes its public key.
pub struct ClassicalKeyPair {
    secret_key: StaticSecret,
    public_key: PublicKey,
}

/// Public key data for classical nodes, shareable with circuit builders.
#[derive(Clone, Debug)]
pub struct ClassicalPublicKey {
    /// Raw X25519 public key bytes (32 bytes)
    pub bytes: [u8; 32],
}

/// Result of a classical key exchange: derived AES-256 key.
pub struct ClassicalSharedSecret {
    /// 32-byte AES-256-GCM key derived via HKDF from the DH shared secret
    pub aes_key: [u8; AES_KEY_SIZE],
}

impl ClassicalKeyPair {
    /// Generate a fresh X25519 key pair.
    ///
    /// Each classical node calls this once at initialization.
    pub fn generate() -> Self {
        let secret_key = StaticSecret::random_from_rng(OsRng);
        let public_key = PublicKey::from(&secret_key);

        log::info!(
            "Generated X25519 key pair (pk: {})",
            hex::encode(public_key.as_bytes())
        );

        Self {
            secret_key,
            public_key,
        }
    }

    /// Get the public key for sharing with circuit builders.
    pub fn public_key(&self) -> ClassicalPublicKey {
        ClassicalPublicKey {
            bytes: *self.public_key.as_bytes(),
        }
    }

    /// Perform Diffie-Hellman key exchange with a peer's public key
    /// and derive an AES-256-GCM key via HKDF.
    ///
    /// Called by the **node** when processing an onion layer:
    /// the layer contains the sender's ephemeral public key, and
    /// the node uses its static secret to compute the shared secret.
    pub fn diffie_hellman(
        &self,
        peer_public_key: &ClassicalPublicKey,
    ) -> CryptoResult<ClassicalSharedSecret> {
        let peer_pk = PublicKey::from(peer_public_key.bytes);
        let raw_shared = self.secret_key.diffie_hellman(&peer_pk);

        derive_aes_key(raw_shared.as_bytes())
    }
}

/// Ephemeral X25519 key pair for the circuit builder (sender side).
///
/// Each onion layer gets a fresh ephemeral key. The ephemeral public
/// key is included in the layer header; the shared secret is used
/// to derive the encryption key for that layer.
pub struct EphemeralKeyExchange {
    /// Ephemeral public key to include in the onion layer header (32 bytes)
    pub ephemeral_public_key: [u8; 32],
    /// Derived AES-256-GCM key from the DH exchange
    pub shared_secret: ClassicalSharedSecret,
}

/// Perform an ephemeral key exchange with a node's static public key.
///
/// Called by the **circuit builder** for each classical node in the circuit.
/// Generates a fresh ephemeral secret, computes the DH shared secret,
/// and derives an AES-256 key.
pub fn ephemeral_key_exchange(
    node_public_key: &ClassicalPublicKey,
) -> CryptoResult<EphemeralKeyExchange> {
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);

    let node_pk = PublicKey::from(node_public_key.bytes);
    let raw_shared = ephemeral_secret.diffie_hellman(&node_pk);

    let shared_secret = derive_aes_key(raw_shared.as_bytes())?;

    Ok(EphemeralKeyExchange {
        ephemeral_public_key: *ephemeral_public.as_bytes(),
        shared_secret,
    })
}

/// Derive an AES-256-GCM key from raw DH shared secret using HKDF-SHA256.
fn derive_aes_key(raw_shared_secret: &[u8]) -> CryptoResult<ClassicalSharedSecret> {
    let hkdf = Hkdf::<Sha256>::new(None, raw_shared_secret);
    let mut aes_key = [0u8; AES_KEY_SIZE];

    hkdf.expand(HKDF_INFO_CLASSICAL, &mut aes_key)
        .map_err(|e| CryptoError::KeyDerivationFailed(format!("HKDF expand failed: {e}")))?;

    Ok(ClassicalSharedSecret { aes_key })
}

// ─── AES-256-GCM Encrypt / Decrypt ───────────────────────────────────────

/// Encrypt plaintext using AES-256-GCM.
///
/// Returns `nonce || ciphertext || tag` as a single byte vector.
/// The nonce is randomly generated and prepended to the output.
pub fn aes_encrypt(key: &[u8; AES_KEY_SIZE], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CryptoError::EncryptionFailed(format!("Invalid AES key: {e}")))?;

    let mut nonce_bytes = [0u8; AES_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| CryptoError::EncryptionFailed(format!("AES-GCM encrypt failed: {e}")))?;

    // Prepend nonce to ciphertext: nonce (12) || ciphertext+tag
    let mut output = Vec::with_capacity(AES_NONCE_SIZE + ciphertext.len());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

/// Decrypt AES-256-GCM ciphertext.
///
/// Expects input format: `nonce (12 bytes) || ciphertext || tag (16 bytes)`.
pub fn aes_decrypt(key: &[u8; AES_KEY_SIZE], data: &[u8]) -> CryptoResult<Vec<u8>> {
    if data.len() < AES_NONCE_SIZE {
        return Err(CryptoError::DecryptionFailed(
            "Data too short: missing nonce".into(),
        ));
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CryptoError::DecryptionFailed(format!("Invalid AES key: {e}")))?;

    let (nonce_bytes, ciphertext) = data.split_at(AES_NONCE_SIZE);
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| CryptoError::DecryptionFailed(format!("AES-GCM decrypt failed: {e}")))
}

// ─── Derive AES key from arbitrary shared secret bytes ───────────────────

/// Derive an AES-256-GCM key from arbitrary shared secret material.
///
/// Used by the hybrid module to derive keys from PQC shared secrets
/// as well as classical ones. Uses HKDF-SHA256 with a context-specific
/// info string.
pub fn derive_aes_key_from_bytes(
    shared_secret: &[u8],
    info: &[u8],
) -> CryptoResult<[u8; AES_KEY_SIZE]> {
    let hkdf = Hkdf::<Sha256>::new(None, shared_secret);
    let mut key = [0u8; AES_KEY_SIZE];

    hkdf.expand(info, &mut key)
        .map_err(|e| CryptoError::KeyDerivationFailed(format!("HKDF expand failed: {e}")))?;

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classical_keygen() {
        let kp = ClassicalKeyPair::generate();
        let pk = kp.public_key();
        assert_eq!(pk.bytes.len(), 32, "X25519 public key should be 32 bytes");
    }

    #[test]
    fn test_classical_dh_roundtrip() {
        // Simulate: circuit builder (ephemeral) ↔ node (static)
        let node_kp = ClassicalKeyPair::generate();
        let node_pk = node_kp.public_key();

        let exchange =
            ephemeral_key_exchange(&node_pk).expect("Ephemeral key exchange should succeed");

        // Node side: DH with ephemeral public key
        let sender_pk = ClassicalPublicKey {
            bytes: exchange.ephemeral_public_key,
        };
        let node_secret = node_kp
            .diffie_hellman(&sender_pk)
            .expect("Node DH should succeed");

        assert_eq!(
            exchange.shared_secret.aes_key, node_secret.aes_key,
            "Both sides must derive the same AES key"
        );
    }

    #[test]
    fn test_aes_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; AES_KEY_SIZE];
        let plaintext = b"Hello, quantum-resilient world!";

        let encrypted = aes_encrypt(&key, plaintext).expect("Encryption should succeed");

        // encrypted = nonce(12) + ciphertext + tag(16)
        assert!(encrypted.len() > AES_NONCE_SIZE + plaintext.len());

        let decrypted = aes_decrypt(&key, &encrypted).expect("Decryption should succeed");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_aes_wrong_key_fails() {
        let key1 = [0x42u8; AES_KEY_SIZE];
        let key2 = [0x43u8; AES_KEY_SIZE];
        let plaintext = b"Secret message";

        let encrypted = aes_encrypt(&key1, plaintext).unwrap();
        let result = aes_decrypt(&key2, &encrypted);

        assert!(result.is_err(), "Decryption with wrong key must fail");
    }

    #[test]
    fn test_aes_tampered_ciphertext_fails() {
        let key = [0x42u8; AES_KEY_SIZE];
        let plaintext = b"Tamper test";

        let mut encrypted = aes_encrypt(&key, plaintext).unwrap();

        // Flip a bit in the ciphertext (after the nonce)
        if encrypted.len() > AES_NONCE_SIZE + 1 {
            encrypted[AES_NONCE_SIZE + 1] ^= 0xFF;
        }

        let result = aes_decrypt(&key, &encrypted);
        assert!(
            result.is_err(),
            "Tampered ciphertext must fail authentication"
        );
    }

    #[test]
    fn test_derive_aes_key_deterministic() {
        let secret = b"test shared secret material";
        let info = b"test-info";

        let key1 = derive_aes_key_from_bytes(secret, info).unwrap();
        let key2 = derive_aes_key_from_bytes(secret, info).unwrap();

        assert_eq!(key1, key2, "Same input must produce same key");
    }

    #[test]
    fn test_derive_aes_key_different_info_different_key() {
        let secret = b"test shared secret";

        let key1 = derive_aes_key_from_bytes(secret, b"info-a").unwrap();
        let key2 = derive_aes_key_from_bytes(secret, b"info-b").unwrap();

        assert_ne!(
            key1, key2,
            "Different info strings must produce different keys"
        );
    }
}
