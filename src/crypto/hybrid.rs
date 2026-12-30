//! Hybrid encryption module combining PQC and classical cryptography.
//!
//! This module provides the core encryption/decryption operations for
//! individual onion layers. Each layer uses either:
//!
//! - **Classical mode**: X25519 ephemeral DH → HKDF → AES-256-GCM
//! - **PQC mode**: ML-KEM-768 encapsulation → HKDF → AES-256-GCM
//! - **Hybrid mode**: Both PQC and classical, with combined key material
//!
//! ## Hybrid Header Wire Format
//!
//! ```text
//! ┌──────────┬────────┬────────────────────┬───────────────────────┬────────────────┐
//! │ version  │ flags  │ ephemeral_pk (32B) │ pqc_ciphertext (1088B)│ AES payload    │
//! │  (1 byte)│(1 byte)│ (classical nodes)  │ (PQC nodes only)      │ nonce+ct+tag   │
//! └──────────┴────────┴────────────────────┴───────────────────────┴────────────────┘
//! ```
//!
//! Flags byte:
//! - bit 0: classical key exchange present
//! - bit 1: PQC key encapsulation present

use crate::crypto::classical::{
    aes_decrypt, aes_encrypt, derive_aes_key_from_bytes, ephemeral_key_exchange,
    ClassicalKeyPair, ClassicalPublicKey,
};
use crate::crypto::pqc::{PqcKeyPair, PqcPublicKey};
use crate::crypto::AES_KEY_SIZE;
use crate::error::{CryptoError, CryptoResult};
use crate::PROTOCOL_VERSION;

/// HKDF info string for PQC-only key derivation
const HKDF_INFO_PQC: &[u8] = b"quantum-hybrid-onion-pqc-v1";

/// HKDF info string for hybrid (combined) key derivation
const HKDF_INFO_HYBRID: &[u8] = b"quantum-hybrid-onion-hybrid-v1";

/// Header flag: classical key exchange present
const FLAG_CLASSICAL: u8 = 0x01;
/// Header flag: PQC encapsulation present
const FLAG_PQC: u8 = 0x02;

/// The type of encryption a node uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeCryptoType {
    /// X25519 + AES-256-GCM only
    Classical,
    /// ML-KEM-768 + AES-256-GCM only
    Pqc,
    /// Both classical and PQC combined (maximum security)
    Hybrid,
}

/// Encrypted onion layer produced by the circuit builder.
///
/// This is what gets included in the onion packet for a specific node.
/// The node reads the header to determine which crypto type was used,
/// then decrypts accordingly.
#[derive(Debug)]
pub struct EncryptedLayer {
    /// Protocol version
    pub version: u8,
    /// Flags indicating which crypto is present
    pub flags: u8,
    /// Ephemeral X25519 public key (present if FLAG_CLASSICAL set)
    pub ephemeral_pk: Option<[u8; 32]>,
    /// ML-KEM-768 ciphertext (present if FLAG_PQC set)
    pub pqc_ciphertext: Option<Vec<u8>>,
    /// AES-256-GCM encrypted payload: nonce || ciphertext || tag
    pub encrypted_payload: Vec<u8>,
}

impl EncryptedLayer {
    /// Serialize this layer to bytes for inclusion in the onion packet.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.version);
        out.push(self.flags);

        if let Some(ref pk) = self.ephemeral_pk {
            out.extend_from_slice(pk);
        }

        if let Some(ref ct) = self.pqc_ciphertext {
            // Prefix PQC ciphertext with its length as u16 big-endian
            let len = ct.len() as u16;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(ct);
        }

        // Payload length as u32 big-endian, then payload
        let plen = self.encrypted_payload.len() as u32;
        out.extend_from_slice(&plen.to_be_bytes());
        out.extend_from_slice(&self.encrypted_payload);

        out
    }

    /// Deserialize a layer from bytes.
    pub fn from_bytes(data: &[u8]) -> CryptoResult<Self> {
        if data.len() < 2 {
            return Err(CryptoError::InvalidKeyMaterial("Layer too short".into()));
        }

        let mut pos = 0;
        let version = data[pos];
        pos += 1;
        let flags = data[pos];
        pos += 1;

        let ephemeral_pk = if flags & FLAG_CLASSICAL != 0 {
            if data.len() < pos + 32 {
                return Err(CryptoError::InvalidKeyMaterial(
                    "Missing ephemeral public key".into(),
                ));
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&data[pos..pos + 32]);
            pos += 32;
            Some(pk)
        } else {
            None
        };

        let pqc_ciphertext = if flags & FLAG_PQC != 0 {
            if data.len() < pos + 2 {
                return Err(CryptoError::InvalidKeyMaterial(
                    "Missing PQC ciphertext length".into(),
                ));
            }
            let ct_len =
                u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
            if data.len() < pos + ct_len {
                return Err(CryptoError::InvalidKeyMaterial(
                    "Truncated PQC ciphertext".into(),
                ));
            }
            let ct = data[pos..pos + ct_len].to_vec();
            pos += ct_len;
            Some(ct)
        } else {
            None
        };

        if data.len() < pos + 4 {
            return Err(CryptoError::InvalidKeyMaterial(
                "Missing payload length".into(),
            ));
        }
        let plen = u32::from_be_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
        ]) as usize;
        pos += 4;

        if data.len() < pos + plen {
            return Err(CryptoError::InvalidKeyMaterial(
                "Truncated encrypted payload".into(),
            ));
        }
        let encrypted_payload = data[pos..pos + plen].to_vec();

        Ok(Self {
            version,
            flags,
            ephemeral_pk,
            pqc_ciphertext,
            encrypted_payload,
        })
    }

    /// Total serialized size in bytes (for packet size analysis).
    pub fn wire_size(&self) -> usize {
        let mut size = 2; // version + flags
        if self.ephemeral_pk.is_some() {
            size += 32;
        }
        if let Some(ref ct) = self.pqc_ciphertext {
            size += 2 + ct.len(); // u16 length prefix + ciphertext
        }
        size += 4 + self.encrypted_payload.len(); // u32 length prefix + payload
        size
    }
}

// ─── Encryption (Circuit Builder Side) ───────────────────────────────────

/// Encrypt a payload for a **classical** node.
///
/// Performs ephemeral X25519 DH with the node's public key,
/// derives an AES-256-GCM key, and encrypts the payload.
pub fn encrypt_classical(
    node_public_key: &ClassicalPublicKey,
    plaintext: &[u8],
) -> CryptoResult<EncryptedLayer> {
    let exchange = ephemeral_key_exchange(node_public_key)?;
    let encrypted_payload = aes_encrypt(&exchange.shared_secret.aes_key, plaintext)?;

    Ok(EncryptedLayer {
        version: PROTOCOL_VERSION,
        flags: FLAG_CLASSICAL,
        ephemeral_pk: Some(exchange.ephemeral_public_key),
        pqc_ciphertext: None,
        encrypted_payload,
    })
}

/// Encrypt a payload for a **PQC** node.
///
/// Encapsulates a shared secret using ML-KEM-768, derives an
/// AES-256-GCM key, and encrypts the payload.
pub fn encrypt_pqc(
    node_public_key: &PqcPublicKey,
    plaintext: &[u8],
) -> CryptoResult<EncryptedLayer> {
    let encaps = PqcKeyPair::encapsulate_with_public_key(node_public_key)?;
    let aes_key = derive_aes_key_from_bytes(&encaps.shared_secret, HKDF_INFO_PQC)?;
    let encrypted_payload = aes_encrypt(&aes_key, plaintext)?;

    Ok(EncryptedLayer {
        version: PROTOCOL_VERSION,
        flags: FLAG_PQC,
        ephemeral_pk: None,
        pqc_ciphertext: Some(encaps.ciphertext),
        encrypted_payload,
    })
}

/// Encrypt a payload for a **hybrid** node (both PQC + classical).
///
/// Performs both X25519 DH and ML-KEM-768 encapsulation, then combines
/// both shared secrets via HKDF to derive a single AES-256-GCM key.
/// This provides security against both classical and quantum adversaries.
pub fn encrypt_hybrid(
    classical_pk: &ClassicalPublicKey,
    pqc_pk: &PqcPublicKey,
    plaintext: &[u8],
) -> CryptoResult<EncryptedLayer> {
    // Classical key exchange
    let exchange = ephemeral_key_exchange(classical_pk)?;

    // PQC encapsulation
    let encaps = PqcKeyPair::encapsulate_with_public_key(pqc_pk)?;

    // Combine both shared secrets, binding both component ciphertexts:
    // classical_ss || pqc_ss || epk || kem_ct
    let combined = combine_shared_secrets(
        &exchange.shared_secret.aes_key,
        &encaps.shared_secret,
        &exchange.ephemeral_public_key,
        &encaps.ciphertext,
    )?;

    let encrypted_payload = aes_encrypt(&combined, plaintext)?;

    Ok(EncryptedLayer {
        version: PROTOCOL_VERSION,
        flags: FLAG_CLASSICAL | FLAG_PQC,
        ephemeral_pk: Some(exchange.ephemeral_public_key),
        pqc_ciphertext: Some(encaps.ciphertext),
        encrypted_payload,
    })
}

// ─── Decryption (Node Side) ─────────────────────────────────────────────

/// Decrypt a layer at a **classical** node.
pub fn decrypt_classical(
    node_keypair: &ClassicalKeyPair,
    layer: &EncryptedLayer,
) -> CryptoResult<Vec<u8>> {
    let ephemeral_pk = layer.ephemeral_pk.ok_or_else(|| {
        CryptoError::DecryptionFailed("Missing ephemeral public key in classical layer".into())
    })?;

    let sender_pk = ClassicalPublicKey {
        bytes: ephemeral_pk,
    };
    let shared = node_keypair.diffie_hellman(&sender_pk)?;

    aes_decrypt(&shared.aes_key, &layer.encrypted_payload)
}

/// Decrypt a layer at a **PQC** node.
pub fn decrypt_pqc(
    node_keypair: &PqcKeyPair,
    layer: &EncryptedLayer,
) -> CryptoResult<Vec<u8>> {
    let ciphertext = layer.pqc_ciphertext.as_ref().ok_or_else(|| {
        CryptoError::DecryptionFailed("Missing PQC ciphertext in PQC layer".into())
    })?;

    let shared_secret = node_keypair.decapsulate(ciphertext)?;
    let aes_key = derive_aes_key_from_bytes(&shared_secret, HKDF_INFO_PQC)?;

    aes_decrypt(&aes_key, &layer.encrypted_payload)
}

/// Decrypt a layer at a **hybrid** node.
pub fn decrypt_hybrid(
    classical_kp: &ClassicalKeyPair,
    pqc_kp: &PqcKeyPair,
    layer: &EncryptedLayer,
) -> CryptoResult<Vec<u8>> {
    // Recover classical shared secret
    let ephemeral_pk = layer.ephemeral_pk.ok_or_else(|| {
        CryptoError::DecryptionFailed("Missing ephemeral pk in hybrid layer".into())
    })?;
    let sender_pk = ClassicalPublicKey {
        bytes: ephemeral_pk,
    };
    let classical_shared = classical_kp.diffie_hellman(&sender_pk)?;

    // Recover PQC shared secret
    let ciphertext = layer.pqc_ciphertext.as_ref().ok_or_else(|| {
        CryptoError::DecryptionFailed("Missing PQC ciphertext in hybrid layer".into())
    })?;
    let pqc_shared = pqc_kp.decapsulate(ciphertext)?;

    // Combine (binding epk and the KEM ciphertext) and decrypt
    let combined = combine_shared_secrets(
        &classical_shared.aes_key,
        &pqc_shared,
        &ephemeral_pk,
        ciphertext,
    )?;
    aes_decrypt(&combined, &layer.encrypted_payload)
}

/// Combine classical and PQC shared secrets into a single AES key.
///
/// Uses HKDF with the concatenated key material
/// `classical_ss || pqc_ss || ephemeral_pk || pqc_ciphertext`.
///
/// Concatenating the two shared secrets gives the AND-combiner: the derived
/// key remains secure as long as either input secret does. Binding both
/// component ciphertexts (the sender's X25519 ephemeral public key and the
/// ML-KEM-768 ciphertext, both already carried in the layer header) into the
/// derivation realises the hypotheses of the KEM-combiner results the design
/// relies on (split-key PRF plus ciphertext binding), closing
/// re-encapsulation and ciphertext-malleability attacks instead of leaning on
/// ML-KEM's ciphertext second-preimage resistance.
fn combine_shared_secrets(
    classical_ss: &[u8],
    pqc_ss: &[u8],
    ephemeral_pk: &[u8],
    pqc_ciphertext: &[u8],
) -> CryptoResult<[u8; AES_KEY_SIZE]> {
    let mut combined_input = Vec::with_capacity(
        classical_ss.len() + pqc_ss.len() + ephemeral_pk.len() + pqc_ciphertext.len(),
    );
    combined_input.extend_from_slice(classical_ss);
    combined_input.extend_from_slice(pqc_ss);
    combined_input.extend_from_slice(ephemeral_pk);
    combined_input.extend_from_slice(pqc_ciphertext);

    derive_aes_key_from_bytes(&combined_input, HKDF_INFO_HYBRID)
}

/// Determine what crypto type a serialized layer uses by inspecting its flags.
pub fn detect_layer_type(layer: &EncryptedLayer) -> NodeCryptoType {
    match (
        layer.flags & FLAG_CLASSICAL != 0,
        layer.flags & FLAG_PQC != 0,
    ) {
        (true, true) => NodeCryptoType::Hybrid,
        (true, false) => NodeCryptoType::Classical,
        (false, true) => NodeCryptoType::Pqc,
        (false, false) => NodeCryptoType::Classical, // fallback
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hybrid combiner must bind both component ciphertexts: deriving
    /// with a different X25519 ephemeral public key or a different ML-KEM
    /// ciphertext must yield a different AES key, while identical inputs
    /// must derive identically (the Section 3.2.3 combiner hypotheses).
    #[test]
    fn test_hybrid_combiner_binds_ciphertexts() {
        let ss_c = [0x11u8; 32];
        let ss_p = [0x22u8; 32];
        let epk = [0x33u8; 32];
        let ct = vec![0x44u8; 1088];

        let k = combine_shared_secrets(&ss_c, &ss_p, &epk, &ct).unwrap();
        assert_eq!(
            k,
            combine_shared_secrets(&ss_c, &ss_p, &epk, &ct).unwrap(),
            "identical inputs must derive the identical key"
        );

        let mut epk2 = epk;
        epk2[0] ^= 1;
        assert_ne!(
            k,
            combine_shared_secrets(&ss_c, &ss_p, &epk2, &ct).unwrap(),
            "a different ephemeral public key must change the derived key"
        );

        let mut ct2 = ct.clone();
        ct2[0] ^= 1;
        assert_ne!(
            k,
            combine_shared_secrets(&ss_c, &ss_p, &epk, &ct2).unwrap(),
            "a different ML-KEM ciphertext must change the derived key"
        );
    }

    #[test]
    fn test_classical_encrypt_decrypt() {
        let node_kp = ClassicalKeyPair::generate();
        let node_pk = node_kp.public_key();

        let plaintext = b"Classical layer payload";
        let layer = encrypt_classical(&node_pk, plaintext).unwrap();

        assert_eq!(layer.flags & FLAG_CLASSICAL, FLAG_CLASSICAL);
        assert!(layer.ephemeral_pk.is_some());
        assert!(layer.pqc_ciphertext.is_none());

        let decrypted = decrypt_classical(&node_kp, &layer).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_pqc_encrypt_decrypt() {
        let node_kp = PqcKeyPair::generate().unwrap();
        let node_pk = node_kp.public_key();

        let plaintext = b"PQC layer payload - quantum resistant!";
        let layer = encrypt_pqc(&node_pk, plaintext).unwrap();

        assert_eq!(layer.flags & FLAG_PQC, FLAG_PQC);
        assert!(layer.ephemeral_pk.is_none());
        assert!(layer.pqc_ciphertext.is_some());

        let decrypted = decrypt_pqc(&node_kp, &layer).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_hybrid_encrypt_decrypt() {
        let classical_kp = ClassicalKeyPair::generate();
        let pqc_kp = PqcKeyPair::generate().unwrap();
        let classical_pk = classical_kp.public_key();
        let pqc_pk = pqc_kp.public_key();

        let plaintext = b"Hybrid layer: best of both worlds";
        let layer = encrypt_hybrid(&classical_pk, &pqc_pk, plaintext).unwrap();

        assert_eq!(layer.flags, FLAG_CLASSICAL | FLAG_PQC);
        assert!(layer.ephemeral_pk.is_some());
        assert!(layer.pqc_ciphertext.is_some());

        let decrypted = decrypt_hybrid(&classical_kp, &pqc_kp, &layer).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_layer_serialization_roundtrip() {
        let node_kp = ClassicalKeyPair::generate();
        let node_pk = node_kp.public_key();

        let plaintext = b"Serialization test payload";
        let layer = encrypt_classical(&node_pk, plaintext).unwrap();

        let bytes = layer.to_bytes();
        let restored = EncryptedLayer::from_bytes(&bytes).unwrap();

        assert_eq!(restored.version, layer.version);
        assert_eq!(restored.flags, layer.flags);
        assert_eq!(restored.ephemeral_pk, layer.ephemeral_pk);
        assert_eq!(restored.encrypted_payload, layer.encrypted_payload);

        let decrypted = decrypt_classical(&node_kp, &restored).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wire_size_comparison() {
        let classical_kp = ClassicalKeyPair::generate();
        let pqc_kp = PqcKeyPair::generate().unwrap();
        let payload = vec![0u8; 256]; // 256 byte payload

        let classical_layer =
            encrypt_classical(&classical_kp.public_key(), &payload).unwrap();
        let pqc_layer =
            encrypt_pqc(&pqc_kp.public_key(), &payload).unwrap();
        let hybrid_layer = encrypt_hybrid(
            &classical_kp.public_key(),
            &pqc_kp.public_key(),
            &payload,
        )
        .unwrap();

        println!("=== Wire Size Comparison (256B payload) ===");
        println!("  Classical: {} bytes", classical_layer.wire_size());
        println!("  PQC:       {} bytes", pqc_layer.wire_size());
        println!("  Hybrid:    {} bytes", hybrid_layer.wire_size());

        // PQC layer should be larger due to 1088-byte ciphertext
        assert!(pqc_layer.wire_size() > classical_layer.wire_size());
        // Hybrid should be largest (has both)
        assert!(hybrid_layer.wire_size() > pqc_layer.wire_size());
    }

    #[test]
    fn test_detect_layer_type() {
        let classical_kp = ClassicalKeyPair::generate();
        let pqc_kp = PqcKeyPair::generate().unwrap();
        let payload = b"test";

        let cl = encrypt_classical(&classical_kp.public_key(), payload).unwrap();
        assert_eq!(detect_layer_type(&cl), NodeCryptoType::Classical);

        let pq = encrypt_pqc(&pqc_kp.public_key(), payload).unwrap();
        assert_eq!(detect_layer_type(&pq), NodeCryptoType::Pqc);

        let hy = encrypt_hybrid(
            &classical_kp.public_key(),
            &pqc_kp.public_key(),
            payload,
        )
        .unwrap();
        assert_eq!(detect_layer_type(&hy), NodeCryptoType::Hybrid);
    }
}
