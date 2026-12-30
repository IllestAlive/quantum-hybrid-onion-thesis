#![allow(unused)]
//! Node types and role assignment for the hybrid onion protocol.
//!
//! Nodes in the circuit are either **classical** or **PQC**, determined
//! by their position index. By default, every 3rd node (index % 3 == 2)
//! is a PQC node; the rest are classical. This can be tuned via the
//! `pqc_interval` parameter.

use serde::{Deserialize, Serialize};

use crate::crypto::classical::{ClassicalKeyPair, ClassicalPublicKey};
use crate::crypto::hybrid::NodeCryptoType;
use crate::crypto::hybrid_sig::{HybridSigningKey, HybridVerifyingKey};
use crate::crypto::pqc::{PqcKeyPair, PqcPublicKey};
use crate::error::{CryptoError, CryptoResult};
use crate::DEFAULT_PQC_INTERVAL;

/// Unique identifier for a node in the network.
pub type NodeId = u64;

/// A node in the onion routing network.
///
/// Each node holds cryptographic key material matching its role:
/// classical nodes hold an X25519 key pair, PQC nodes hold both
/// X25519 and ML-KEM-768 key pairs.
pub struct OnionNode {
    /// Unique node identifier
    pub id: NodeId,
    /// The crypto type this node uses
    pub crypto_type: NodeCryptoType,
    /// X25519 key pair (all nodes have this)
    pub classical_keypair: ClassicalKeyPair,
    /// ML-KEM-768 key pair (only PQC / hybrid nodes)
    pub pqc_keypair: Option<PqcKeyPair>,
    /// Hybrid signing key pair (ML-DSA-65 + ECDSA) for blockchain identity
    pub signing_keypair: Option<HybridSigningKey>,
}

/// Public identity of a node, shareable in the network directory.
/// Circuit builders use this to construct onion layers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodePublicInfo {
    pub id: NodeId,
    pub crypto_type: NodeCryptoTypeTag,
    /// X25519 public key bytes (32 bytes, always present)
    pub classical_pk_bytes: Vec<u8>,
    /// ML-KEM-768 public key bytes (1184 bytes, PQC nodes only)
    pub pqc_pk_bytes: Option<Vec<u8>>,
    /// SHA-256 hash of the hybrid verifying key (32 bytes, if signing key present)
    pub verifying_key_hash: Option<Vec<u8>>,
}

/// Serializable tag for the node crypto type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeCryptoTypeTag {
    Classical,
    Pqc,
    Hybrid,
}

impl From<NodeCryptoType> for NodeCryptoTypeTag {
    fn from(t: NodeCryptoType) -> Self {
        match t {
            NodeCryptoType::Classical => NodeCryptoTypeTag::Classical,
            NodeCryptoType::Pqc => NodeCryptoTypeTag::Pqc,
            NodeCryptoType::Hybrid => NodeCryptoTypeTag::Hybrid,
        }
    }
}

impl OnionNode {
    /// Create a new classical-only node.
    pub fn new_classical(id: NodeId) -> Self {
        Self {
            id,
            crypto_type: NodeCryptoType::Classical,
            classical_keypair: ClassicalKeyPair::generate(),
            pqc_keypair: None,
            signing_keypair: None,
        }
    }

    /// Create a new PQC node (holds both classical and PQC keys).
    ///
    /// PQC nodes use ML-KEM-768 for the primary key exchange but
    /// also maintain classical keys for the hybrid combination.
    pub fn new_pqc(id: NodeId) -> CryptoResult<Self> {
        let pqc_kp = PqcKeyPair::generate()?;
        Ok(Self {
            id,
            crypto_type: NodeCryptoType::Pqc,
            classical_keypair: ClassicalKeyPair::generate(),
            pqc_keypair: Some(pqc_kp),
            signing_keypair: None,
        })
    }

    /// Create a new hybrid node (uses both classical and PQC combined).
    pub fn new_hybrid(id: NodeId) -> CryptoResult<Self> {
        let pqc_kp = PqcKeyPair::generate()?;
        Ok(Self {
            id,
            crypto_type: NodeCryptoType::Hybrid,
            classical_keypair: ClassicalKeyPair::generate(),
            pqc_keypair: Some(pqc_kp),
            signing_keypair: None,
        })
    }

    /// Enable blockchain identity by generating a hybrid signing key pair.
    ///
    /// This adds ML-DSA-65 + ECDSA signing capability for on-chain
    /// node registration and signature verification.
    pub fn enable_signing(&mut self) -> CryptoResult<()> {
        self.signing_keypair = Some(HybridSigningKey::generate()?);
        Ok(())
    }

    /// Get the hybrid verifying key (if signing is enabled).
    pub fn hybrid_verifying_key(&self) -> Option<HybridVerifyingKey> {
        self.signing_keypair.as_ref().map(|sk| sk.verifying_key())
    }

    /// Get the public info for this node (for the network directory).
    pub fn public_info(&self) -> NodePublicInfo {
        use sha2::{Digest, Sha256};

        let vk_hash = self.signing_keypair.as_ref().map(|sk| {
            let vk = sk.verifying_key();
            let vk_bytes = vk.to_bytes();
            Sha256::digest(&vk_bytes).to_vec()
        });

        NodePublicInfo {
            id: self.id,
            crypto_type: self.crypto_type.into(),
            classical_pk_bytes: self.classical_keypair.public_key().bytes.to_vec(),
            pqc_pk_bytes: self.pqc_keypair.as_ref().map(|kp| kp.public_key().bytes),
            verifying_key_hash: vk_hash,
        }
    }

    /// Get the classical public key.
    pub fn classical_public_key(&self) -> ClassicalPublicKey {
        self.classical_keypair.public_key()
    }

    /// Get the PQC public key (if this is a PQC/hybrid node).
    pub fn pqc_public_key(&self) -> Option<PqcPublicKey> {
        self.pqc_keypair.as_ref().map(|kp| kp.public_key())
    }
}

/// Determine the crypto type for a node at a given circuit position.
///
/// The rule: every `pqc_interval`-th node uses PQC. For `pqc_interval = 3`,
/// nodes at positions 2, 5, 8, 11, ... are PQC nodes (0-indexed).
///
/// This implements the "selective PQC placement" strategy from the thesis:
/// balancing quantum resilience against computational overhead.
pub fn assign_node_role(
    circuit_position: usize,
    pqc_interval: usize,
) -> NodeCryptoType {
    if pqc_interval == 0 {
        return NodeCryptoType::Classical;
    }

    if (circuit_position + 1) % pqc_interval == 0 {
        NodeCryptoType::Pqc
    } else {
        NodeCryptoType::Classical
    }
}

/// Generate a set of nodes for a circuit with automatic role assignment.
///
/// This is the primary factory for building test circuits.
pub fn generate_circuit_nodes(
    count: usize,
    pqc_interval: usize,
) -> CryptoResult<Vec<OnionNode>> {
    let mut nodes = Vec::with_capacity(count);

    for i in 0..count {
        let role = assign_node_role(i, pqc_interval);
        let node = match role {
            NodeCryptoType::Classical => OnionNode::new_classical(i as NodeId),
            NodeCryptoType::Pqc => OnionNode::new_pqc(i as NodeId)?,
            NodeCryptoType::Hybrid => OnionNode::new_hybrid(i as NodeId)?,
        };

        log::debug!(
            "Node {} assigned role: {:?}",
            i,
            role
        );

        nodes.push(node);
    }

    // Report PQC density
    let pqc_count = nodes
        .iter()
        .filter(|n| n.crypto_type != NodeCryptoType::Classical)
        .count();
    log::info!(
        "Generated {} nodes: {} classical, {} PQC ({:.0}% quantum-resistant)",
        count,
        count - pqc_count,
        pqc_count,
        (pqc_count as f64 / count as f64) * 100.0
    );

    Ok(nodes)
}

/// Generate a "defense-grade" circuit where **every** node is a Hybrid node
/// (X25519 + ML-KEM-768 combined per layer).
///
/// This is the maximum-assurance routing profile: it corresponds to PQC
/// ratio `r = 1.0` with the classical and post-quantum key exchanges
/// AND-composed at every hop, so that recovering any layer requires
/// breaking *both* X25519 and ML-KEM-768. It removes the "classical-only
/// hop" surface entirely and is the configuration recommended for
/// enterprise / defense deployments (at the cost of higher per-hop
/// bandwidth and CPU — quantified in the benchmarks).
pub fn generate_all_hybrid_nodes(count: usize) -> CryptoResult<Vec<OnionNode>> {
    let mut nodes = Vec::with_capacity(count);
    for i in 0..count {
        nodes.push(OnionNode::new_hybrid(i as NodeId)?);
    }
    log::info!(
        "Generated {} defense-grade nodes: 100% Hybrid (X25519 + ML-KEM-768 per hop)",
        count
    );
    Ok(nodes)
}

/// Generate a selective-density circuit with a **hardened exit hop**.
///
/// This is identical to [`generate_circuit_nodes`] except that the exit
/// (last) node is forced to be post-quantum if the selective rule would
/// otherwise have left it classical. The exit hop seals the innermost
/// onion layer, which carries the message payload; forcing it to a PQC
/// node guarantees that the payload itself is quantum-sealed regardless of
/// the chosen interval, which the plain selective profile does not ensure
/// (e.g. a 7-node circuit with interval 3 leaves the exit classical). This
/// directly serves the payload-confidentiality goal (G1) at the cost of one
/// additional post-quantum encapsulation.
pub fn generate_circuit_nodes_exit_hardened(
    count: usize,
    pqc_interval: usize,
) -> CryptoResult<Vec<OnionNode>> {
    let mut nodes = generate_circuit_nodes(count, pqc_interval)?;
    if let Some(exit) = nodes.last_mut() {
        if exit.crypto_type == NodeCryptoType::Classical {
            let exit_id = exit.id;
            *exit = OnionNode::new_pqc(exit_id)?;
            log::info!(
                "Exit-hardened circuit: forced exit node {} to PQC (payload quantum-sealed)",
                exit_id
            );
        }
    }
    Ok(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_role_assignment_default() {
        // Default interval = 3: positions 2, 5, 8 are PQC
        let interval = DEFAULT_PQC_INTERVAL;
        assert_eq!(assign_node_role(0, interval), NodeCryptoType::Classical);
        assert_eq!(assign_node_role(1, interval), NodeCryptoType::Classical);
        assert_eq!(assign_node_role(2, interval), NodeCryptoType::Pqc);
        assert_eq!(assign_node_role(3, interval), NodeCryptoType::Classical);
        assert_eq!(assign_node_role(4, interval), NodeCryptoType::Classical);
        assert_eq!(assign_node_role(5, interval), NodeCryptoType::Pqc);
    }

    #[test]
    fn test_node_role_assignment_every_2nd() {
        let interval = 2;
        assert_eq!(assign_node_role(0, interval), NodeCryptoType::Classical);
        assert_eq!(assign_node_role(1, interval), NodeCryptoType::Pqc);
        assert_eq!(assign_node_role(2, interval), NodeCryptoType::Classical);
        assert_eq!(assign_node_role(3, interval), NodeCryptoType::Pqc);
    }

    #[test]
    fn test_node_role_assignment_no_pqc() {
        // interval = 0 means all classical
        assert_eq!(assign_node_role(0, 0), NodeCryptoType::Classical);
        assert_eq!(assign_node_role(5, 0), NodeCryptoType::Classical);
    }

    #[test]
    fn test_generate_7_node_circuit() {
        let nodes = generate_circuit_nodes(7, DEFAULT_PQC_INTERVAL).unwrap();
        assert_eq!(nodes.len(), 7);

        // Nodes 2, 5 should be PQC
        assert_eq!(nodes[0].crypto_type, NodeCryptoType::Classical);
        assert_eq!(nodes[1].crypto_type, NodeCryptoType::Classical);
        assert_eq!(nodes[2].crypto_type, NodeCryptoType::Pqc);
        assert_eq!(nodes[3].crypto_type, NodeCryptoType::Classical);
        assert_eq!(nodes[4].crypto_type, NodeCryptoType::Classical);
        assert_eq!(nodes[5].crypto_type, NodeCryptoType::Pqc);
        assert_eq!(nodes[6].crypto_type, NodeCryptoType::Classical);

        // PQC nodes should have PQC keys
        assert!(nodes[2].pqc_keypair.is_some());
        assert!(nodes[5].pqc_keypair.is_some());
        assert!(nodes[0].pqc_keypair.is_none());
    }

    #[test]
    fn test_exit_hardened_circuit() {
        // 7 nodes, interval 3: the exit (index 6) is classical under the plain
        // selective rule; exit-hardening must force it to a PQC node so the
        // payload layer is quantum-sealed.
        let plain = generate_circuit_nodes(7, 3).unwrap();
        assert_eq!(plain[6].crypto_type, NodeCryptoType::Classical);

        let hardened = generate_circuit_nodes_exit_hardened(7, 3).unwrap();
        assert_eq!(hardened.len(), 7);
        assert_ne!(
            hardened[6].crypto_type,
            NodeCryptoType::Classical,
            "exit hop must be post-quantum so the payload is quantum-sealed (G1)"
        );
        assert!(hardened[6].pqc_keypair.is_some());
        // Interior selective assignment is unchanged (positions 2 and 5 PQC).
        assert_eq!(hardened[2].crypto_type, NodeCryptoType::Pqc);
        assert_eq!(hardened[5].crypto_type, NodeCryptoType::Pqc);
    }

    #[test]
    fn test_generate_all_hybrid_defense_grade() {
        let nodes = generate_all_hybrid_nodes(7).unwrap();
        assert_eq!(nodes.len(), 7);
        // Every node must be Hybrid and hold both classical + PQC keys.
        for node in &nodes {
            assert_eq!(node.crypto_type, NodeCryptoType::Hybrid);
            assert!(node.pqc_keypair.is_some());
        }
    }

    #[test]
    fn test_node_public_info() {
        let node = OnionNode::new_pqc(42).unwrap();
        let info = node.public_info();

        assert_eq!(info.id, 42);
        assert_eq!(info.crypto_type, NodeCryptoTypeTag::Pqc);
        assert_eq!(info.classical_pk_bytes.len(), 32);
        assert!(info.pqc_pk_bytes.is_some());
        assert_eq!(info.pqc_pk_bytes.unwrap().len(), 1184);
    }
}
