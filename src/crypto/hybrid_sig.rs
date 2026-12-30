//! Hybrid digital signature scheme combining ML-DSA-65 and ECDSA secp256k1.
//!
//! The hybrid signature is an AND-composition: both signatures must verify
//! for the hybrid verification to succeed. This provides security as long
//! as *either* the classical or the post-quantum scheme remains unbroken.
//!
//! ## Wire Format
//!
//! ```text
//! ┌────────────────────┬────────────────────┬──────────────────┬──────────────┐
//! │ pqc_sig_len (2B)   │ pqc_signature      │ ecdsa_signature  │              │
//! │ big-endian u16     │ (up to 3309 bytes) │ (64 bytes)       │              │
//! └────────────────────┴────────────────────┴──────────────────┴──────────────┘
//! ```
//!
//! ## Security Model
//!
//! The hybrid scheme satisfies EUF-CMA security if either ML-DSA-65 or ECDSA
//! is EUF-CMA secure. A quantum adversary who breaks ECDSA (via Shor's algorithm)
//! still cannot forge signatures because ML-DSA-65 remains secure. Conversely,
//! if a classical attack on lattice-based signatures is found, ECDSA still holds.

use crate::crypto::signatures::{
    ecdsa_verify, pqc_verify, EcdsaSigningKey, EcdsaVerifyingKey, PqcSigningKey, PqcVerifyingKey,
};
use crate::error::{CryptoError, CryptoResult};

/// A hybrid signing key pair holding both ML-DSA-65 and ECDSA keys.
pub struct HybridSigningKey {
    pub pqc_key: PqcSigningKey,
    pub ecdsa_key: EcdsaSigningKey,
}

/// A hybrid verifying key holding both public keys.
#[derive(Clone, Debug)]
pub struct HybridVerifyingKey {
    pub pqc_vk: PqcVerifyingKey,
    pub ecdsa_vk: EcdsaVerifyingKey,
}

/// A hybrid signature containing both ML-DSA-65 and ECDSA signatures.
#[derive(Clone, Debug)]
pub struct HybridSignature {
    pub pqc_signature: Vec<u8>,
    pub ecdsa_signature: Vec<u8>,
}

impl HybridSigningKey {
    /// Generate a fresh hybrid key pair (ML-DSA-65 + ECDSA secp256k1).
    pub fn generate() -> CryptoResult<Self> {
        let pqc_key = PqcSigningKey::generate()?;
        let ecdsa_key = EcdsaSigningKey::generate();

        log::info!("Generated hybrid signing key pair (ML-DSA-65 + ECDSA secp256k1)");

        Ok(Self { pqc_key, ecdsa_key })
    }

    /// Get the hybrid verifying key.
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            pqc_vk: self.pqc_key.verifying_key(),
            ecdsa_vk: self.ecdsa_key.verifying_key(),
        }
    }

    /// Sign a message with both ML-DSA-65 and ECDSA.
    pub fn sign(&self, message: &[u8]) -> CryptoResult<HybridSignature> {
        let pqc_signature = self.pqc_key.sign(message)?;
        let ecdsa_signature = self.ecdsa_key.sign(message)?;

        Ok(HybridSignature {
            pqc_signature,
            ecdsa_signature,
        })
    }
}

impl HybridSignature {
    /// Serialize the hybrid signature to bytes.
    ///
    /// Format: `[pqc_sig_len: 2B big-endian] [pqc_sig] [ecdsa_sig]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let pqc_len = self.pqc_signature.len() as u16;
        let mut bytes =
            Vec::with_capacity(2 + self.pqc_signature.len() + self.ecdsa_signature.len());
        bytes.extend_from_slice(&pqc_len.to_be_bytes());
        bytes.extend_from_slice(&self.pqc_signature);
        bytes.extend_from_slice(&self.ecdsa_signature);
        bytes
    }

    /// Deserialize a hybrid signature from bytes.
    pub fn from_bytes(data: &[u8]) -> CryptoResult<Self> {
        if data.len() < 2 {
            return Err(CryptoError::InvalidKeyMaterial(
                "Hybrid signature too short".into(),
            ));
        }

        let pqc_len = u16::from_be_bytes([data[0], data[1]]) as usize;
        let expected_min = 2 + pqc_len + 64; // 64 bytes for ECDSA signature

        if data.len() < expected_min {
            return Err(CryptoError::InvalidKeyMaterial(format!(
                "Hybrid signature too short: expected at least {} bytes, got {}",
                expected_min,
                data.len()
            )));
        }

        let pqc_signature = data[2..2 + pqc_len].to_vec();
        let ecdsa_signature = data[2 + pqc_len..2 + pqc_len + 64].to_vec();

        Ok(Self {
            pqc_signature,
            ecdsa_signature,
        })
    }

    /// Total size of the serialized hybrid signature.
    pub fn serialized_size(&self) -> usize {
        2 + self.pqc_signature.len() + self.ecdsa_signature.len()
    }
}

impl HybridVerifyingKey {
    pub fn fingerprint(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(self.to_bytes()).into()
    }

    /// Serialize the hybrid verifying key to bytes.
    ///
    /// Format: `[pqc_pk_len: 2B big-endian] [pqc_pk] [ecdsa_pk]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let pqc_len = self.pqc_vk.bytes.len() as u16;
        let mut bytes = Vec::with_capacity(2 + self.pqc_vk.bytes.len() + self.ecdsa_vk.bytes.len());
        bytes.extend_from_slice(&pqc_len.to_be_bytes());
        bytes.extend_from_slice(&self.pqc_vk.bytes);
        bytes.extend_from_slice(&self.ecdsa_vk.bytes);
        bytes
    }

    /// Deserialize a hybrid verifying key from bytes.
    pub fn from_bytes(data: &[u8]) -> CryptoResult<Self> {
        if data.len() < 2 {
            return Err(CryptoError::InvalidKeyMaterial(
                "Hybrid verifying key too short".into(),
            ));
        }

        let pqc_len = u16::from_be_bytes([data[0], data[1]]) as usize;

        if data.len() < 2 + pqc_len + 33 {
            return Err(CryptoError::InvalidKeyMaterial(format!(
                "Hybrid verifying key too short: expected at least {} bytes, got {}",
                2 + pqc_len + 33,
                data.len()
            )));
        }

        let pqc_vk = PqcVerifyingKey {
            bytes: data[2..2 + pqc_len].to_vec(),
        };
        let ecdsa_vk = EcdsaVerifyingKey {
            bytes: data[2 + pqc_len..2 + pqc_len + 33].to_vec(),
        };

        Ok(Self { pqc_vk, ecdsa_vk })
    }

    /// Total size of the serialized hybrid verifying key.
    pub fn serialized_size(&self) -> usize {
        2 + self.pqc_vk.bytes.len() + self.ecdsa_vk.bytes.len()
    }
}

/// Verify a hybrid signature (both ML-DSA-65 and ECDSA must pass).
pub fn hybrid_verify(
    message: &[u8],
    signature: &HybridSignature,
    public_key: &HybridVerifyingKey,
) -> CryptoResult<()> {
    // Both must pass — AND composition
    pqc_verify(message, &signature.pqc_signature, &public_key.pqc_vk)?;
    ecdsa_verify(message, &signature.ecdsa_signature, &public_key.ecdsa_vk)?;

    Ok(())
}

/// Verify only the PQC component of a hybrid signature.
pub fn hybrid_verify_pqc_only(
    message: &[u8],
    signature: &HybridSignature,
    public_key: &HybridVerifyingKey,
) -> CryptoResult<()> {
    pqc_verify(message, &signature.pqc_signature, &public_key.pqc_vk)
}

/// Verify only the ECDSA component of a hybrid signature.
pub fn hybrid_verify_ecdsa_only(
    message: &[u8],
    signature: &HybridSignature,
    public_key: &HybridVerifyingKey,
) -> CryptoResult<()> {
    ecdsa_verify(message, &signature.ecdsa_signature, &public_key.ecdsa_vk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hybrid_keygen() {
        let kp = HybridSigningKey::generate().expect("Hybrid keygen should succeed");
        let vk = kp.verifying_key();

        // ML-DSA-65 pk = 1952 bytes, ECDSA compressed pk = 33 bytes
        assert_eq!(vk.pqc_vk.bytes.len(), 1952);
        assert_eq!(vk.ecdsa_vk.bytes.len(), 33);
    }

    #[test]
    fn test_hybrid_sign_verify_roundtrip() {
        let kp = HybridSigningKey::generate().unwrap();
        let message = b"Hybrid quantum-resilient signature test";

        let sig = kp.sign(message).expect("Hybrid signing should succeed");
        assert!(sig.pqc_signature.len() <= 3309);
        assert_eq!(sig.ecdsa_signature.len(), 64);

        let vk = kp.verifying_key();
        hybrid_verify(message, &sig, &vk).expect("Hybrid verification should succeed");
    }

    #[test]
    fn test_hybrid_wrong_key_rejects() {
        let kp1 = HybridSigningKey::generate().unwrap();
        let kp2 = HybridSigningKey::generate().unwrap();
        let message = b"Signed by kp1";

        let sig = kp1.sign(message).unwrap();
        let wrong_vk = kp2.verifying_key();

        assert!(
            hybrid_verify(message, &sig, &wrong_vk).is_err(),
            "Wrong hybrid key must reject"
        );
    }

    #[test]
    fn test_hybrid_tampered_message_rejects() {
        let kp = HybridSigningKey::generate().unwrap();
        let message = b"Original";

        let sig = kp.sign(message).unwrap();
        let vk = kp.verifying_key();

        assert!(
            hybrid_verify(b"Tampered", &sig, &vk).is_err(),
            "Tampered message must reject"
        );
    }

    #[test]
    fn test_hybrid_partial_verification() {
        let kp = HybridSigningKey::generate().unwrap();
        let message = b"Test partial verification";

        let sig = kp.sign(message).unwrap();
        let vk = kp.verifying_key();

        hybrid_verify_pqc_only(message, &sig, &vk).expect("PQC-only verification should succeed");
        hybrid_verify_ecdsa_only(message, &sig, &vk)
            .expect("ECDSA-only verification should succeed");
    }

    #[test]
    fn test_hybrid_signature_serialization() {
        let kp = HybridSigningKey::generate().unwrap();
        let message = b"Serialization test";

        let sig = kp.sign(message).unwrap();
        let bytes = sig.to_bytes();

        let deserialized =
            HybridSignature::from_bytes(&bytes).expect("Deserialization should succeed");

        assert_eq!(sig.pqc_signature, deserialized.pqc_signature);
        assert_eq!(sig.ecdsa_signature, deserialized.ecdsa_signature);

        // Verify the deserialized signature
        let vk = kp.verifying_key();
        hybrid_verify(message, &deserialized, &vk).expect("Deserialized signature should verify");
    }

    #[test]
    fn test_hybrid_verifying_key_serialization() {
        let kp = HybridSigningKey::generate().unwrap();
        let vk = kp.verifying_key();
        let bytes = vk.to_bytes();

        let deserialized =
            HybridVerifyingKey::from_bytes(&bytes).expect("VK deserialization should succeed");

        assert_eq!(vk.pqc_vk.bytes, deserialized.pqc_vk.bytes);
        assert_eq!(vk.ecdsa_vk.bytes, deserialized.ecdsa_vk.bytes);

        // Verify with deserialized key
        let message = b"VK serialization test";
        let sig = kp.sign(message).unwrap();
        hybrid_verify(message, &sig, &deserialized).expect("Deserialized VK should verify");
    }

    #[test]
    fn test_hybrid_signature_size_report() {
        let kp = HybridSigningKey::generate().unwrap();
        let message = b"Size measurement";

        let sig = kp.sign(message).unwrap();
        let vk = kp.verifying_key();

        println!("=== Hybrid Signature Sizes ===");
        println!("  PQC signature:   {} bytes", sig.pqc_signature.len());
        println!("  ECDSA signature: {} bytes", sig.ecdsa_signature.len());
        println!(
            "  Hybrid total:    {} bytes (serialized: {})",
            sig.pqc_signature.len() + sig.ecdsa_signature.len(),
            sig.serialized_size(),
        );
        println!("  PQC public key:    {} bytes", vk.pqc_vk.bytes.len());
        println!("  ECDSA public key:  {} bytes", vk.ecdsa_vk.bytes.len());
        println!(
            "  Hybrid VK total:   {} bytes (serialized: {})",
            vk.pqc_vk.bytes.len() + vk.ecdsa_vk.bytes.len(),
            vk.serialized_size(),
        );
    }
}
