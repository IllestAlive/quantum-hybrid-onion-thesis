//! Post-quantum cryptography module using ML-KEM-768 (Kyber) via liboqs.
//!
//! ML-KEM-768 is a lattice-based key encapsulation mechanism standardized
//! by NIST in FIPS 203 (2024). It provides IND-CCA2 security against both
//! classical and quantum adversaries.
//!
//! ## Key Sizes (ML-KEM-768)
//! - Public key:  1,184 bytes
//! - Secret key:  2,400 bytes
//! - Ciphertext:  1,088 bytes
//! - Shared secret: 32 bytes
//!
//! ## Usage
//! ```no_run
//! use quantum_hybrid_onion::crypto::pqc::PqcKeyPair;
//!
//! // Node generates a key pair
//! let keypair = PqcKeyPair::generate().unwrap();
//!
//! // Sender encapsulates a shared secret using the node's public key
//! let encaps = keypair.encapsulate().unwrap();
//!
//! // Node decapsulates to recover the same shared secret
//! let shared_secret_node = keypair.decapsulate(&encaps.ciphertext).unwrap();
//!
//! assert_eq!(encaps.shared_secret, shared_secret_node);
//! ```

use oqs::kem::{self, Algorithm, Kem};

use crate::error::{CryptoError, CryptoResult};

/// ML-KEM-768 algorithm identifier used throughout the protocol by default.
const KEM_ALGORITHM: Algorithm = Algorithm::MlKem768;

/// Supported ML-KEM parameter sets (NIST FIPS 203).
///
/// The live onion/ledger path runs at [`PqcLevel::MlKem768`] (NIST Level 3,
/// the "SECRET" tier). Upgrading to Level 5 is a parameter swap, not a
/// redesign: the same liboqs backend exposes ML-KEM-1024, verified by the
/// `test_ml_kem_1024_level5_capability` unit test. This is the
/// "defense-grade / TOP SECRET" tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqcLevel {
    /// ML-KEM-768 — NIST Level 3 (~AES-192). Protocol default.
    MlKem768,
    /// ML-KEM-1024 — NIST Level 5 (~AES-256). Defense-grade upgrade.
    MlKem1024,
}

impl PqcLevel {
    /// Map to the underlying liboqs algorithm identifier.
    fn algorithm(self) -> Algorithm {
        match self {
            PqcLevel::MlKem768 => Algorithm::MlKem768,
            PqcLevel::MlKem1024 => Algorithm::MlKem1024,
        }
    }

    /// Human-readable label including the NIST security level.
    pub fn label(self) -> &'static str {
        match self {
            PqcLevel::MlKem768 => "ML-KEM-768 (NIST Level 3)",
            PqcLevel::MlKem1024 => "ML-KEM-1024 (NIST Level 5)",
        }
    }
}

/// A post-quantum key pair for ML-KEM-768 key encapsulation.
///
/// This wraps the liboqs KEM operations and provides a clean interface
/// for the hybrid encryption layer. Each PQC node in the onion circuit
/// holds one of these key pairs.
pub struct PqcKeyPair {
    /// The KEM scheme instance
    kem: Kem,
    /// The node's public key (sent to circuit builder)
    public_key: kem::PublicKey,
    /// The node's secret key (never leaves the node)
    secret_key: kem::SecretKey,
}

/// Encapsulation result: ciphertext + shared secret
pub struct PqcEncapsulation {
    /// Ciphertext to send to the node (1,088 bytes for ML-KEM-768)
    pub ciphertext: Vec<u8>,
    /// Shared secret derived by the sender (32 bytes)
    pub shared_secret: Vec<u8>,
}

/// Public key data that can be shared with circuit builders.
/// This is what gets advertised in the node directory.
#[derive(Clone, Debug)]
pub struct PqcPublicKey {
    /// Raw public key bytes (1,184 bytes for ML-KEM-768)
    pub bytes: Vec<u8>,
}

impl PqcKeyPair {
    /// Generate a fresh ML-KEM-768 key pair.
    ///
    /// This should be called once when a PQC node initializes.
    /// The public key is shared with the network; the secret key
    /// is kept locally for decapsulation.
    pub fn generate() -> CryptoResult<Self> {
        oqs::init();

        let kem = Kem::new(KEM_ALGORITHM)
            .map_err(|e| CryptoError::PqcKeyGenFailed(format!("Failed to init ML-KEM-768: {e}")))?;

        let (public_key, secret_key) = kem
            .keypair()
            .map_err(|e| CryptoError::PqcKeyGenFailed(format!("Keypair generation failed: {e}")))?;

        log::info!(
            "Generated ML-KEM-768 key pair (pk: {} bytes, sk: {} bytes)",
            public_key.as_ref().len(),
            secret_key.as_ref().len()
        );

        Ok(Self {
            kem,
            public_key,
            secret_key,
        })
    }

    /// Generate a key pair at an explicit [`PqcLevel`].
    ///
    /// `generate()` is equivalent to `generate_with_level(PqcLevel::MlKem768)`.
    /// Use `PqcLevel::MlKem1024` for the NIST Level 5 / defense-grade tier.
    pub fn generate_with_level(level: PqcLevel) -> CryptoResult<Self> {
        oqs::init();

        let kem = Kem::new(level.algorithm()).map_err(|e| {
            CryptoError::PqcKeyGenFailed(format!("Failed to init {}: {e}", level.label()))
        })?;

        let (public_key, secret_key) = kem
            .keypair()
            .map_err(|e| CryptoError::PqcKeyGenFailed(format!("Keypair generation failed: {e}")))?;

        log::info!(
            "Generated {} key pair (pk: {} bytes, sk: {} bytes)",
            level.label(),
            public_key.as_ref().len(),
            secret_key.as_ref().len()
        );

        Ok(Self {
            kem,
            public_key,
            secret_key,
        })
    }

    /// Get the public key for sharing with circuit builders.
    pub fn public_key(&self) -> PqcPublicKey {
        PqcPublicKey {
            bytes: self.public_key.as_ref().to_vec(),
        }
    }

    /// Encapsulate: generate a shared secret and ciphertext using this
    /// key pair's public key.
    ///
    /// Called by the **circuit builder** (sender) who knows the node's
    /// public key. Returns:
    /// - `ciphertext`: included in the onion layer for this node
    /// - `shared_secret`: used to derive the AES-256-GCM key for this layer
    pub fn encapsulate(&self) -> CryptoResult<PqcEncapsulation> {
        let (ciphertext, shared_secret) = self
            .kem
            .encapsulate(&self.public_key)
            .map_err(|e| CryptoError::PqcEncapsFailed(format!("Encapsulation failed: {e}")))?;

        log::debug!(
            "ML-KEM-768 encapsulation: ct={} bytes, ss={} bytes",
            ciphertext.as_ref().len(),
            shared_secret.as_ref().len()
        );

        Ok(PqcEncapsulation {
            ciphertext: ciphertext.into_vec(),
            shared_secret: shared_secret.into_vec(),
        })
    }

    /// Encapsulate using an external public key (from a different node).
    ///
    /// This is the typical flow: the circuit builder has the node's public
    /// key from the directory and encapsulates against it.
    pub fn encapsulate_with_public_key(
        public_key: &PqcPublicKey,
    ) -> CryptoResult<PqcEncapsulation> {
        oqs::init();

        let kem = Kem::new(KEM_ALGORITHM)
            .map_err(|e| CryptoError::PqcEncapsFailed(format!("Failed to init ML-KEM-768: {e}")))?;

        let pk_ref = kem
            .public_key_from_bytes(&public_key.bytes)
            .ok_or_else(|| {
                CryptoError::InvalidKeyMaterial("Invalid ML-KEM-768 public key bytes".into())
            })?;

        let (ciphertext, shared_secret) = kem
            .encapsulate(pk_ref)
            .map_err(|e| CryptoError::PqcEncapsFailed(format!("Encapsulation failed: {e}")))?;

        Ok(PqcEncapsulation {
            ciphertext: ciphertext.into_vec(),
            shared_secret: shared_secret.into_vec(),
        })
    }

    /// Decapsulate: recover the shared secret from a ciphertext.
    ///
    /// Called by the **PQC node** when it receives an onion layer
    /// containing a PQC ciphertext. The recovered shared secret is
    /// used to derive the AES-256-GCM key for decrypting this layer.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        let ct_ref = self.kem.ciphertext_from_bytes(ciphertext).ok_or_else(|| {
            CryptoError::InvalidKeyMaterial(format!(
                "Invalid ciphertext length: expected {}, got {}",
                self.kem.length_ciphertext(),
                ciphertext.len()
            ))
        })?;

        let shared_secret = self
            .kem
            .decapsulate(&self.secret_key, ct_ref)
            .map_err(|e| CryptoError::PqcDecapsFailed(format!("Decapsulation failed: {e}")))?;

        log::debug!(
            "ML-KEM-768 decapsulation: recovered {} byte shared secret",
            shared_secret.as_ref().len()
        );

        Ok(shared_secret.into_vec())
    }

    /// Get the expected ciphertext size for ML-KEM-768 (1,088 bytes).
    pub fn ciphertext_size(&self) -> usize {
        self.kem.length_ciphertext()
    }

    /// Get the expected public key size for ML-KEM-768 (1,184 bytes).
    pub fn public_key_size(&self) -> usize {
        self.kem.length_public_key()
    }

    /// Get the expected shared secret size (32 bytes).
    pub fn shared_secret_size(&self) -> usize {
        self.kem.length_shared_secret()
    }
}

/// Print ML-KEM parameter information for debugging/documentation.
///
/// Shows both the protocol-default Level 3 (ML-KEM-768) and the
/// defense-grade Level 5 (ML-KEM-1024) parameter sets, demonstrating that
/// the Level 5 upgrade path is available in the same backend.
pub fn print_parameters() {
    oqs::init();
    for (level, header) in [
        (
            PqcLevel::MlKem768,
            "=== ML-KEM-768 Parameters (NIST Level 3 — default) ===",
        ),
        (
            PqcLevel::MlKem1024,
            "=== ML-KEM-1024 Parameters (NIST Level 5 — defense-grade) ===",
        ),
    ] {
        if let Ok(kem) = Kem::new(level.algorithm()) {
            println!("{header}");
            println!("  Public key size:    {} bytes", kem.length_public_key());
            println!("  Secret key size:    {} bytes", kem.length_secret_key());
            println!("  Ciphertext size:    {} bytes", kem.length_ciphertext());
            println!("  Shared secret size: {} bytes", kem.length_shared_secret());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keygen() {
        let kp = PqcKeyPair::generate().expect("Key generation should succeed");
        assert_eq!(
            kp.public_key_size(),
            1184,
            "ML-KEM-768 pk should be 1184 bytes"
        );
        assert_eq!(
            kp.ciphertext_size(),
            1088,
            "ML-KEM-768 ct should be 1088 bytes"
        );
        assert_eq!(
            kp.shared_secret_size(),
            32,
            "Shared secret should be 32 bytes"
        );
    }

    #[test]
    fn test_ml_kem_1024_level5_capability() {
        // Proves the defense-grade / NIST Level 5 upgrade path works through
        // the same liboqs backend — a parameter swap, not a redesign.
        let kp = PqcKeyPair::generate_with_level(PqcLevel::MlKem1024)
            .expect("ML-KEM-1024 keygen should succeed");

        assert_eq!(
            kp.public_key_size(),
            1568,
            "ML-KEM-1024 pk should be 1568 bytes"
        );
        assert_eq!(
            kp.ciphertext_size(),
            1568,
            "ML-KEM-1024 ct should be 1568 bytes"
        );
        assert_eq!(
            kp.shared_secret_size(),
            32,
            "Shared secret should be 32 bytes"
        );

        let encaps = kp.encapsulate().expect("Encapsulation should succeed");
        let recovered = kp
            .decapsulate(&encaps.ciphertext)
            .expect("Decapsulation should succeed");
        assert_eq!(
            encaps.shared_secret, recovered,
            "ML-KEM-1024 shared secrets must match after roundtrip"
        );
    }

    #[test]
    fn test_encapsulate_decapsulate_roundtrip() {
        let kp = PqcKeyPair::generate().expect("Key generation should succeed");

        // Encapsulate
        let encaps = kp.encapsulate().expect("Encapsulation should succeed");
        assert_eq!(encaps.ciphertext.len(), 1088);
        assert_eq!(encaps.shared_secret.len(), 32);

        // Decapsulate
        let recovered = kp
            .decapsulate(&encaps.ciphertext)
            .expect("Decapsulation should succeed");

        assert_eq!(
            encaps.shared_secret, recovered,
            "Shared secrets must match after roundtrip"
        );
    }

    #[test]
    fn test_encapsulate_with_external_public_key() {
        let kp = PqcKeyPair::generate().expect("Key generation should succeed");
        let pk = kp.public_key();

        // Simulate circuit builder using only the public key
        let encaps = PqcKeyPair::encapsulate_with_public_key(&pk)
            .expect("Encapsulation with external pk should succeed");

        // Node decapsulates
        let recovered = kp
            .decapsulate(&encaps.ciphertext)
            .expect("Decapsulation should succeed");

        assert_eq!(encaps.shared_secret, recovered);
    }

    #[test]
    fn test_different_keypairs_produce_different_secrets() {
        let kp1 = PqcKeyPair::generate().unwrap();
        let kp2 = PqcKeyPair::generate().unwrap();

        let encaps1 = kp1.encapsulate().unwrap();
        let encaps2 = kp2.encapsulate().unwrap();

        assert_ne!(
            encaps1.shared_secret, encaps2.shared_secret,
            "Different key pairs should produce different shared secrets"
        );
    }

    #[test]
    fn test_wrong_keypair_decapsulation_fails_or_differs() {
        let kp1 = PqcKeyPair::generate().unwrap();
        let kp2 = PqcKeyPair::generate().unwrap();

        let encaps = kp1.encapsulate().unwrap();

        // Decapsulating with wrong key should produce a different secret
        // (ML-KEM uses implicit rejection — returns a pseudorandom value)
        let wrong_secret = kp2.decapsulate(&encaps.ciphertext).unwrap();
        assert_ne!(
            encaps.shared_secret, wrong_secret,
            "Wrong key should yield different shared secret (implicit rejection)"
        );
    }
}
