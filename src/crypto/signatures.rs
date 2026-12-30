//! Individual signature schemes: ML-DSA-65 (post-quantum) and ECDSA secp256k1 (classical).
//!
//! This module provides standalone implementations of both signature schemes
//! used in the hybrid signature construction. Each scheme can be used
//! independently for benchmarking and comparison.
//!
//! ## ML-DSA-65 (FIPS 204)
//! - Public key:  1,952 bytes
//! - Secret key:  4,032 bytes
//! - Signature:   3,309 bytes (max)
//! - NIST Level:  3
//!
//! ## ECDSA secp256k1
//! - Public key:  33 bytes (compressed)
//! - Secret key:  32 bytes
//! - Signature:   64 bytes (r || s)

use k256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as K256Signature, SigningKey, VerifyingKey,
};
use oqs::sig::{Algorithm, Sig};
use rand_core::OsRng;

use crate::error::{CryptoError, CryptoResult};

// ─── ML-DSA-65 (Post-Quantum Digital Signature) ─────────────────────────────

/// ML-DSA-65 algorithm identifier
const SIG_ALGORITHM: Algorithm = Algorithm::MlDsa65;

/// ML-DSA-65 signing key pair.
pub struct PqcSigningKey {
    sig: Sig,
    public_key: oqs::sig::PublicKey,
    secret_key: oqs::sig::SecretKey,
}

/// ML-DSA-65 public verification key, shareable with verifiers.
#[derive(Clone, Debug)]
pub struct PqcVerifyingKey {
    pub bytes: Vec<u8>,
}

impl PqcSigningKey {
    /// Generate a fresh ML-DSA-65 key pair.
    pub fn generate() -> CryptoResult<Self> {
        oqs::init();

        let sig = Sig::new(SIG_ALGORITHM).map_err(|e| {
            CryptoError::PqcSigKeyGenFailed(format!("Failed to init ML-DSA-65: {e}"))
        })?;

        let (public_key, secret_key) = sig.keypair().map_err(|e| {
            CryptoError::PqcSigKeyGenFailed(format!("Keypair generation failed: {e}"))
        })?;

        log::info!(
            "Generated ML-DSA-65 key pair (pk: {} bytes, sk: {} bytes, max sig: {} bytes)",
            public_key.as_ref().len(),
            secret_key.as_ref().len(),
            sig.length_signature(),
        );

        Ok(Self {
            sig,
            public_key,
            secret_key,
        })
    }

    /// Get the public verifying key.
    pub fn verifying_key(&self) -> PqcVerifyingKey {
        PqcVerifyingKey {
            bytes: self.public_key.as_ref().to_vec(),
        }
    }

    /// Sign a message with ML-DSA-65.
    pub fn sign(&self, message: &[u8]) -> CryptoResult<Vec<u8>> {
        let signature = self
            .sig
            .sign(message, &self.secret_key)
            .map_err(|e| CryptoError::PqcSignFailed(format!("ML-DSA-65 sign failed: {e}")))?;

        Ok(signature.into_vec())
    }

    /// Get the public key size.
    pub fn public_key_size(&self) -> usize {
        self.sig.length_public_key()
    }

    /// Get the secret key size.
    pub fn secret_key_size(&self) -> usize {
        self.sig.length_secret_key()
    }

    /// Get the maximum signature size.
    pub fn max_signature_size(&self) -> usize {
        self.sig.length_signature()
    }
}

/// Verify an ML-DSA-65 signature against a public key.
pub fn pqc_verify(
    message: &[u8],
    signature: &[u8],
    public_key: &PqcVerifyingKey,
) -> CryptoResult<()> {
    oqs::init();

    let sig = Sig::new(SIG_ALGORITHM)
        .map_err(|e| CryptoError::PqcVerifyFailed(format!("Failed to init ML-DSA-65: {e}")))?;

    let pk_ref = sig
        .public_key_from_bytes(&public_key.bytes)
        .ok_or_else(|| {
            CryptoError::InvalidKeyMaterial("Invalid ML-DSA-65 public key bytes".into())
        })?;

    let sig_ref = sig
        .signature_from_bytes(signature)
        .ok_or_else(|| CryptoError::PqcVerifyFailed("Invalid ML-DSA-65 signature bytes".into()))?;

    sig.verify(message, sig_ref, pk_ref)
        .map_err(|e| CryptoError::PqcVerifyFailed(format!("ML-DSA-65 verification failed: {e}")))
}

/// Print ML-DSA-65 parameter information.
pub fn print_pqc_sig_parameters() {
    oqs::init();
    if let Ok(sig) = Sig::new(SIG_ALGORITHM) {
        println!("=== ML-DSA-65 Parameters ===");
        println!("  Public key size:    {} bytes", sig.length_public_key());
        println!("  Secret key size:    {} bytes", sig.length_secret_key());
        println!("  Max signature size: {} bytes", sig.length_signature());
        println!("  NIST level:         {}", sig.claimed_nist_level());
        println!("  EUF-CMA:           {}", sig.is_euf_cma());
    }
}

// ─── ECDSA secp256k1 (Classical Digital Signature) ──────────────────────────

/// ECDSA secp256k1 signing key pair.
pub struct EcdsaSigningKey {
    signing_key: SigningKey,
}

/// ECDSA secp256k1 public verification key, shareable with verifiers.
#[derive(Clone, Debug)]
pub struct EcdsaVerifyingKey {
    /// Compressed public key bytes (33 bytes)
    pub bytes: Vec<u8>,
}

impl EcdsaSigningKey {
    /// Generate a fresh ECDSA secp256k1 key pair.
    pub fn generate() -> Self {
        let signing_key = SigningKey::random(&mut OsRng);

        log::info!("Generated ECDSA secp256k1 key pair (pk: 33 bytes compressed, sk: 32 bytes)");

        Self { signing_key }
    }

    /// Get the public verifying key (compressed encoding).
    pub fn verifying_key(&self) -> EcdsaVerifyingKey {
        let vk = self.signing_key.verifying_key();
        EcdsaVerifyingKey {
            bytes: vk.to_encoded_point(true).as_bytes().to_vec(),
        }
    }

    /// Sign a message with ECDSA secp256k1.
    ///
    /// The message is hashed with SHA-256 internally by the k256 crate.
    pub fn sign(&self, message: &[u8]) -> CryptoResult<Vec<u8>> {
        let signature: K256Signature = self.signing_key.sign(message);
        Ok(signature.to_bytes().to_vec())
    }
}

/// Verify an ECDSA secp256k1 signature against a public key.
pub fn ecdsa_verify(
    message: &[u8],
    signature: &[u8],
    public_key: &EcdsaVerifyingKey,
) -> CryptoResult<()> {
    let vk = VerifyingKey::from_sec1_bytes(&public_key.bytes)
        .map_err(|e| CryptoError::InvalidKeyMaterial(format!("Invalid ECDSA public key: {e}")))?;

    let sig = K256Signature::from_slice(signature).map_err(|e| {
        CryptoError::EcdsaVerifyFailed(format!("Invalid ECDSA signature bytes: {e}"))
    })?;

    vk.verify(message, &sig)
        .map_err(|e| CryptoError::EcdsaVerifyFailed(format!("ECDSA verification failed: {e}")))
}

/// Print ECDSA secp256k1 parameter information.
pub fn print_ecdsa_parameters() {
    println!("=== ECDSA secp256k1 Parameters ===");
    println!("  Public key size:    33 bytes (compressed)");
    println!("  Secret key size:    32 bytes");
    println!("  Signature size:     64 bytes (r || s)");
    println!("  Curve:              secp256k1");
    println!("  Hash:               SHA-256");
}

// Only the encrypted identity store needs access to the signing material.
impl PqcSigningKey {
    pub(crate) fn secret_bytes(&self) -> &[u8] {
        self.secret_key.as_ref()
    }

    pub(crate) fn restore(public: &[u8], secret: &[u8]) -> CryptoResult<Self> {
        oqs::init();
        let sig =
            Sig::new(SIG_ALGORITHM).map_err(|e| CryptoError::PqcSigKeyGenFailed(e.to_string()))?;
        let invalid = || CryptoError::InvalidKeyMaterial("Invalid ML-DSA-65 key".into());
        let public_key = sig
            .public_key_from_bytes(public)
            .ok_or_else(invalid)?
            .to_owned();
        let secret_key = sig
            .secret_key_from_bytes(secret)
            .ok_or_else(invalid)?
            .to_owned();
        Ok(Self {
            sig,
            public_key,
            secret_key,
        })
    }
}

impl EcdsaSigningKey {
    pub(crate) fn secret_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(self.signing_key.to_bytes().to_vec())
    }
    pub(crate) fn restore(bytes: &[u8]) -> CryptoResult<Self> {
        let signing_key = SigningKey::from_slice(bytes)
            .map_err(|_| CryptoError::InvalidKeyMaterial("Invalid ECDSA key".into()))?;
        Ok(Self { signing_key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pqc_sig_keygen() {
        let kp = PqcSigningKey::generate().expect("ML-DSA-65 keygen should succeed");
        assert_eq!(kp.public_key_size(), 1952);
        assert_eq!(kp.secret_key_size(), 4032);
        assert_eq!(kp.max_signature_size(), 3309);
    }

    #[test]
    fn test_ml_dsa_87_level5_capability() {
        // Proves the defense-grade / NIST Level 5 signature upgrade path
        // (ML-DSA-87) works through the same liboqs backend — a parameter
        // swap, not a redesign.
        oqs::init();
        let sig = Sig::new(Algorithm::MlDsa87).expect("ML-DSA-87 should be available");
        assert_eq!(
            sig.claimed_nist_level(),
            5,
            "ML-DSA-87 targets NIST Level 5"
        );

        let (pk, sk) = sig.keypair().expect("ML-DSA-87 keypair");
        let message = b"defense-grade NIST Level 5 signature";
        let signature = sig.sign(message, &sk).expect("ML-DSA-87 sign");
        sig.verify(message, &signature, &pk)
            .expect("ML-DSA-87 verification should succeed");
    }

    #[test]
    fn test_pqc_sign_verify_roundtrip() {
        let kp = PqcSigningKey::generate().unwrap();
        let message = b"Quantum resilient test message";

        let signature = kp.sign(message).expect("Signing should succeed");
        assert!(signature.len() <= 3309);

        let vk = kp.verifying_key();
        pqc_verify(message, &signature, &vk).expect("Verification should succeed");
    }

    #[test]
    fn test_pqc_wrong_key_rejects() {
        let kp1 = PqcSigningKey::generate().unwrap();
        let kp2 = PqcSigningKey::generate().unwrap();
        let message = b"Signed by kp1";

        let signature = kp1.sign(message).unwrap();
        let wrong_vk = kp2.verifying_key();

        assert!(
            pqc_verify(message, &signature, &wrong_vk).is_err(),
            "Wrong public key must reject signature"
        );
    }

    #[test]
    fn test_pqc_tampered_message_rejects() {
        let kp = PqcSigningKey::generate().unwrap();
        let message = b"Original message";

        let signature = kp.sign(message).unwrap();
        let vk = kp.verifying_key();

        assert!(
            pqc_verify(b"Tampered message", &signature, &vk).is_err(),
            "Tampered message must reject"
        );
    }

    #[test]
    fn test_ecdsa_keygen() {
        let kp = EcdsaSigningKey::generate();
        let vk = kp.verifying_key();
        assert_eq!(
            vk.bytes.len(),
            33,
            "Compressed secp256k1 pk should be 33 bytes"
        );
    }

    #[test]
    fn test_ecdsa_sign_verify_roundtrip() {
        let kp = EcdsaSigningKey::generate();
        let message = b"Classical signature test";

        let signature = kp.sign(message).expect("Signing should succeed");
        assert_eq!(signature.len(), 64);

        let vk = kp.verifying_key();
        ecdsa_verify(message, &signature, &vk).expect("Verification should succeed");
    }

    #[test]
    fn test_ecdsa_wrong_key_rejects() {
        let kp1 = EcdsaSigningKey::generate();
        let kp2 = EcdsaSigningKey::generate();
        let message = b"Signed by kp1";

        let signature = kp1.sign(message).unwrap();
        let wrong_vk = kp2.verifying_key();

        assert!(
            ecdsa_verify(message, &signature, &wrong_vk).is_err(),
            "Wrong key must reject"
        );
    }

    #[test]
    fn test_ecdsa_tampered_message_rejects() {
        let kp = EcdsaSigningKey::generate();
        let message = b"Original message";

        let signature = kp.sign(message).unwrap();
        let vk = kp.verifying_key();

        assert!(
            ecdsa_verify(b"Tampered message", &signature, &vk).is_err(),
            "Tampered message must reject"
        );
    }
}
