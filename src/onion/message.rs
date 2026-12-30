//! Onion message construction and layer-by-layer unwrapping.
//!
//! This module implements the core onion routing logic:
//! - **Wrapping** (sender side): encrypts a plaintext message under
//!   multiple layers, one per circuit node, from exit to entry.
//! - **Unwrapping** (node side): each node peels one layer to reveal
//!   either the next layer (for relay nodes) or the plaintext (for
//!   the exit node).
//!
//! ## Onion Construction Order
//!
//! For a circuit `[N1, N2, N3, N4, N5]`:
//! 1. Encrypt plaintext with N5's key → layer_5
//! 2. Encrypt layer_5 with N4's key → layer_4
//! 3. Encrypt layer_4 with N3's key → layer_3 (PQC if N3 is PQC node)
//! 4. Encrypt layer_3 with N2's key → layer_2
//! 5. Encrypt layer_2 with N1's key → layer_1 (final onion packet)
//!
//! Each node peels one layer and forwards the result.

use crate::crypto::classical::ClassicalPublicKey;
use crate::crypto::hybrid::{
    decrypt_classical, decrypt_hybrid, decrypt_pqc, encrypt_classical,
    encrypt_hybrid, encrypt_pqc, EncryptedLayer,
};
use crate::crypto::pqc::PqcPublicKey;
use crate::error::{OnionError, OnionResult};
use crate::onion::circuit::Circuit;
use crate::onion::node::{NodeCryptoTypeTag, NodePublicInfo, OnionNode};
use crate::onion::MAX_PAYLOAD_SIZE;

/// A fully wrapped onion message ready for routing.
#[derive(Debug)]
pub struct OnionMessage {
    /// The serialized onion packet (outermost layer)
    pub data: Vec<u8>,
    /// Number of layers (for debugging/metrics)
    pub layer_count: usize,
}

/// Result of unwrapping one layer at a node.
#[derive(Debug)]
pub enum UnwrapResult {
    /// This node is a relay: forward the inner data to the next node
    Relay { next_layer_data: Vec<u8> },
    /// This node is the exit: the plaintext has been recovered
    Exit { plaintext: Vec<u8> },
}

/// Wrap a plaintext message in onion layers for the given circuit.
///
/// Encrypts from the **exit node inward** to the **entry node**,
/// so that the entry node peels the first layer and each subsequent
/// node peels the next.
pub fn wrap_message(
    plaintext: &[u8],
    circuit: &Circuit,
) -> OnionResult<OnionMessage> {
    if plaintext.len() > MAX_PAYLOAD_SIZE {
        return Err(OnionError::MessageTooLarge {
            size: plaintext.len(),
            max_size: MAX_PAYLOAD_SIZE,
        });
    }

    if circuit.path.is_empty() {
        return Err(OnionError::InvalidCircuit("Empty circuit".into()));
    }

    let layer_count = circuit.path.len();
    let mut current_data = plaintext.to_vec();

    // Encrypt from exit (last) to entry (first)
    for (i, node_info) in circuit.path.iter().enumerate().rev() {
        let layer = encrypt_for_node(node_info, &current_data).map_err(|e| {
            OnionError::Crypto(e)
        })?;

        current_data = layer.to_bytes();

        log::debug!(
            "Wrapped layer {} (node {}, {:?}): {} bytes",
            layer_count - i,
            node_info.id,
            node_info.crypto_type,
            current_data.len()
        );
    }

    log::info!(
        "Onion message wrapped: {} layers, {} → {} bytes",
        layer_count,
        plaintext.len(),
        current_data.len()
    );

    Ok(OnionMessage {
        data: current_data,
        layer_count,
    })
}

/// Unwrap one layer of an onion message at the given node.
///
/// Returns either `Relay` (forward inner data) or `Exit` (plaintext).
/// The caller determines if this is the exit node based on circuit
/// position.
pub fn unwrap_layer(
    node: &OnionNode,
    onion_data: &[u8],
    is_exit_node: bool,
) -> OnionResult<UnwrapResult> {
    let layer = EncryptedLayer::from_bytes(onion_data).map_err(|e| {
        OnionError::UnwrapFailed {
            node_index: node.id as usize,
            reason: format!("Failed to parse layer: {e}"),
        }
    })?;

    let inner_data = decrypt_at_node(node, &layer).map_err(|e| {
        OnionError::UnwrapFailed {
            node_index: node.id as usize,
            reason: format!("Decryption failed: {e}"),
        }
    })?;

    if is_exit_node {
        Ok(UnwrapResult::Exit {
            plaintext: inner_data,
        })
    } else {
        Ok(UnwrapResult::Relay {
            next_layer_data: inner_data,
        })
    }
}

/// Simulate routing a message through an entire circuit.
///
/// This is the primary end-to-end test function: wraps a message,
/// then unwraps it at each node in sequence, verifying the plaintext
/// is recovered at the exit.
pub fn route_message_through_circuit(
    plaintext: &[u8],
    circuit: &Circuit,
    nodes: &[OnionNode],
) -> OnionResult<Vec<u8>> {
    let onion = wrap_message(plaintext, circuit)?;
    let mut current_data = onion.data;

    for (i, node) in nodes.iter().enumerate() {
        let is_exit = i == nodes.len() - 1;

        match unwrap_layer(node, &current_data, is_exit)? {
            UnwrapResult::Relay { next_layer_data } => {
                log::debug!(
                    "Node {} (relay, {:?}): peeled layer, {} bytes remaining",
                    node.id,
                    node.crypto_type,
                    next_layer_data.len()
                );
                current_data = next_layer_data;
            }
            UnwrapResult::Exit { plaintext } => {
                log::info!(
                    "Node {} (exit): recovered {} byte plaintext",
                    node.id,
                    plaintext.len()
                );
                return Ok(plaintext);
            }
        }
    }

    Err(OnionError::UnwrapFailed {
        node_index: nodes.len(),
        reason: "Reached end of circuit without exit".into(),
    })
}

// ─── Internal Helpers ────────────────────────────────────────────────────

/// Encrypt data for a specific node based on its crypto type.
fn encrypt_for_node(
    node_info: &NodePublicInfo,
    plaintext: &[u8],
) -> Result<EncryptedLayer, crate::error::CryptoError> {
    let classical_pk = ClassicalPublicKey {
        bytes: node_info
            .classical_pk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| {
                crate::error::CryptoError::InvalidKeyMaterial(
                    "Invalid classical pk length".into(),
                )
            })?,
    };

    match node_info.crypto_type {
        NodeCryptoTypeTag::Classical => encrypt_classical(&classical_pk, plaintext),
        NodeCryptoTypeTag::Pqc => {
            let pqc_pk = PqcPublicKey {
                bytes: node_info
                    .pqc_pk_bytes
                    .as_ref()
                    .ok_or_else(|| {
                        crate::error::CryptoError::InvalidKeyMaterial(
                            "PQC node missing PQC public key".into(),
                        )
                    })?
                    .clone(),
            };
            encrypt_pqc(&pqc_pk, plaintext)
        }
        NodeCryptoTypeTag::Hybrid => {
            let pqc_pk = PqcPublicKey {
                bytes: node_info
                    .pqc_pk_bytes
                    .as_ref()
                    .ok_or_else(|| {
                        crate::error::CryptoError::InvalidKeyMaterial(
                            "Hybrid node missing PQC public key".into(),
                        )
                    })?
                    .clone(),
            };
            encrypt_hybrid(&classical_pk, &pqc_pk, plaintext)
        }
    }
}

/// Decrypt data at a specific node based on its crypto type.
fn decrypt_at_node(
    node: &OnionNode,
    layer: &EncryptedLayer,
) -> Result<Vec<u8>, crate::error::CryptoError> {
    match node.crypto_type {
        crate::crypto::hybrid::NodeCryptoType::Classical => {
            decrypt_classical(&node.classical_keypair, layer)
        }
        crate::crypto::hybrid::NodeCryptoType::Pqc => {
            let pqc_kp = node.pqc_keypair.as_ref().ok_or_else(|| {
                crate::error::CryptoError::InvalidKeyMaterial(
                    "PQC node missing PQC keypair".into(),
                )
            })?;
            decrypt_pqc(pqc_kp, layer)
        }
        crate::crypto::hybrid::NodeCryptoType::Hybrid => {
            let pqc_kp = node.pqc_keypair.as_ref().ok_or_else(|| {
                crate::error::CryptoError::InvalidKeyMaterial(
                    "Hybrid node missing PQC keypair".into(),
                )
            })?;
            decrypt_hybrid(&node.classical_keypair, pqc_kp, layer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onion::node::generate_circuit_nodes;
    use crate::DEFAULT_PQC_INTERVAL;

    #[test]
    fn test_wrap_unwrap_3_node_circuit() {
        let nodes = generate_circuit_nodes(3, DEFAULT_PQC_INTERVAL).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        let plaintext = b"Hello through 3-node onion circuit!";
        let recovered =
            route_message_through_circuit(plaintext, &circuit, &nodes).unwrap();

        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn test_wrap_unwrap_7_node_circuit() {
        let nodes = generate_circuit_nodes(7, DEFAULT_PQC_INTERVAL).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        let plaintext = b"Quantum-resilient message through 7-node hybrid onion circuit!";
        let recovered =
            route_message_through_circuit(plaintext, &circuit, &nodes).unwrap();

        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn test_wrap_unwrap_all_classical() {
        // pqc_interval = 0 → all classical nodes
        let nodes = generate_circuit_nodes(5, 0).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        let plaintext = b"All-classical circuit test";
        let recovered =
            route_message_through_circuit(plaintext, &circuit, &nodes).unwrap();

        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn test_wrap_unwrap_every_2nd_pqc() {
        // Higher PQC density: every 2nd node
        let nodes = generate_circuit_nodes(6, 2).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        assert_eq!(circuit.pqc_node_count(), 3);

        let plaintext = b"High PQC density test";
        let recovered =
            route_message_through_circuit(plaintext, &circuit, &nodes).unwrap();

        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn test_onion_size_growth() {
        let nodes = generate_circuit_nodes(7, DEFAULT_PQC_INTERVAL).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        let plaintext = vec![0u8; 256];
        let onion = wrap_message(&plaintext, &circuit).unwrap();

        println!(
            "Onion growth: {}B plaintext → {}B onion ({} layers, {:.1}x overhead)",
            plaintext.len(),
            onion.data.len(),
            onion.layer_count,
            onion.data.len() as f64 / plaintext.len() as f64
        );

        // Onion should be larger than plaintext
        assert!(onion.data.len() > plaintext.len());
    }

    #[test]
    fn test_empty_payload() {
        let nodes = generate_circuit_nodes(3, DEFAULT_PQC_INTERVAL).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        let plaintext = b"";
        let recovered =
            route_message_through_circuit(plaintext, &circuit, &nodes).unwrap();

        assert_eq!(recovered, plaintext);
    }
}
