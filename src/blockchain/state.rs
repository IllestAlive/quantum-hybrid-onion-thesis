//! In-memory blockchain state management.
//!
//! The chain state tracks all data derived from applying transactions:
//! - **Node Registry**: all registered onion routing nodes with their keys
//! - **Circuit Registry**: anchored circuit metadata for audit trail
//! - **Message Log**: anchored message hashes
//! - **Threat Level**: configurable PQC density parameter

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::blockchain::transaction::{
    AnchorCircuitTx, RegisterNodeTx, SendMessageTx, Transaction,
};
use crate::crypto::hybrid_sig::HybridVerifyingKey;
use crate::error::{BlockchainError, BlockchainResult};
use crate::onion::node::{NodeCryptoTypeTag, NodeId, NodePublicInfo};

/// Dynamic threat level controlling PQC density in new circuits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatLevel {
    /// 25% PQC nodes (pqc_interval = 4)
    Low,
    /// 33% PQC nodes (pqc_interval = 3) — default
    Medium,
    /// 50% PQC nodes (pqc_interval = 2)
    High,
    /// 100% PQC nodes (pqc_interval = 1)
    Critical,
}

impl ThreatLevel {
    /// Get the PQC interval for this threat level.
    pub fn pqc_interval(&self) -> usize {
        match self {
            ThreatLevel::Low => 4,
            ThreatLevel::Medium => 3,
            ThreatLevel::High => 2,
            ThreatLevel::Critical => 1,
        }
    }

    /// Human-readable name.
    pub fn name(&self) -> &'static str {
        match self {
            ThreatLevel::Low => "LOW",
            ThreatLevel::Medium => "MEDIUM",
            ThreatLevel::High => "HIGH",
            ThreatLevel::Critical => "CRITICAL",
        }
    }
}

impl Default for ThreatLevel {
    fn default() -> Self {
        ThreatLevel::Medium
    }
}

/// A node that has been registered on the blockchain.
#[derive(Clone, Debug)]
pub struct RegisteredNode {
    /// The node's public identity (classical + PQC keys, crypto type)
    pub info: NodePublicInfo,
    /// The node's hybrid verifying key for signature verification
    pub verifying_key: HybridVerifyingKey,
    /// Network listen address
    pub listen_addr: String,
    /// Block number when this node was registered
    pub registered_at_block: u64,
}

/// Serializable registered node info for network queries.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisteredNodeInfo {
    pub node_id: NodeId,
    pub crypto_type: NodeCryptoTypeTag,
    pub classical_pk: Vec<u8>,
    pub pqc_pk: Option<Vec<u8>>,
    pub listen_addr: String,
}

impl From<&RegisteredNode> for RegisteredNodeInfo {
    fn from(node: &RegisteredNode) -> Self {
        Self {
            node_id: node.info.id,
            crypto_type: node.info.crypto_type,
            classical_pk: node.info.classical_pk_bytes.clone(),
            pqc_pk: node.info.pqc_pk_bytes.clone(),
            listen_addr: node.listen_addr.clone(),
        }
    }
}

/// In-memory blockchain state derived from applied transactions.
pub struct ChainState {
    /// Registered nodes: node_id -> RegisteredNode
    pub node_registry: HashMap<NodeId, RegisteredNode>,
    /// Anchored circuits: circuit_id -> AnchorCircuitTx
    pub circuit_registry: HashMap<[u8; 32], AnchorCircuitTx>,
    /// Message audit log: message_hash -> SendMessageTx
    pub message_log: HashMap<[u8; 32], SendMessageTx>,
    /// Current block height
    pub height: u64,
    /// Dynamic PQC density parameter
    pub threat_level: ThreatLevel,
}

impl ChainState {
    /// Create empty chain state.
    pub fn new() -> Self {
        Self {
            node_registry: HashMap::new(),
            circuit_registry: HashMap::new(),
            message_log: HashMap::new(),
            height: 0,
            threat_level: ThreatLevel::default(),
        }
    }

    /// Enforce identity continuity for a node (re-)registration.
    ///
    /// Once a `node_id` is registered, its long-term hybrid verifying key IS
    /// its on-chain identity. Threat-adaptive reconfiguration lets a node rotate its
    /// X25519/ML-KEM key material (`classical_pk`/`pqc_pk`) and `crypto_type`,
    /// but the verifying key must stay constant. A "self-signed" payload alone
    /// is signed by whatever key it carries, which gives no continuity of
    /// identity: anyone able to land a transaction in a block could re-register
    /// an existing relay's `node_id` with an attacker-controlled verifying key
    /// and key material (registry poisoning / key substitution), letting them
    /// decrypt onion layers senders subsequently encapsulate to that relay.
    ///
    /// A re-registration is accepted only when its verifying key matches the
    /// one already on record for this `node_id`; first-time registrations
    /// always pass. The threat-adaptive re-key path re-signs with the SAME
    /// long-term `HybridSigningKey`, so legitimate rotation still passes.
    fn check_register_continuity(&self, reg: &RegisterNodeTx) -> BlockchainResult<()> {
        if let Some(existing) = self.node_registry.get(&reg.node_id) {
            if existing.verifying_key.to_bytes() != reg.verifying_key {
                return Err(BlockchainError::InvalidTransaction(format!(
                    "node {} re-registration changes its long-term verifying key; \
                     key substitution is not permitted — a re-registration must be \
                     signed by the originally registered identity key",
                    reg.node_id
                )));
            }
        }
        Ok(())
    }

    /// Validate a transaction against the current state.
    ///
    /// Checks constraints like: no duplicate node IDs, referenced nodes must exist.
    pub fn validate_tx(&self, tx: &Transaction) -> BlockchainResult<()> {
        match tx {
            Transaction::RegisterNode(reg) => {
                // The registration payload must be self-signed by the hybrid
                // verifying key embedded in it, and (if the node_id already
                // exists) must preserve that node's long-term identity key.
                reg.verify_signature()?;
                self.check_register_continuity(reg)?;
                Ok(())
            }
            Transaction::AnchorCircuit(anchor) => {
                // All referenced nodes must be registered
                for &node_id in &anchor.node_ids {
                    if !self.node_registry.contains_key(&node_id) {
                        return Err(BlockchainError::UnknownNode(node_id));
                    }
                }
                // Verify creator's signature
                let creator_node = self.node_registry.get(&anchor.creator_node_id).ok_or(
                    BlockchainError::UnknownNode(anchor.creator_node_id),
                )?;
                anchor.verify_signature(&creator_node.verifying_key)?;
                Ok(())
            }
            Transaction::SendMessage(msg) => {
                // The circuit must have been anchored
                if !self.circuit_registry.contains_key(&msg.circuit_id) {
                    return Err(BlockchainError::InvalidTransaction(
                        "Referenced circuit not found".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Apply a single transaction to update state.
    ///
    /// The transaction should be validated first via `validate_tx()`.
    pub fn apply_tx(
        &mut self,
        tx: &Transaction,
        current_block: u64,
    ) -> BlockchainResult<()> {
        match tx {
            Transaction::RegisterNode(reg) => {
                // Authoritative identity-continuity enforcement. `receive_block`
                // applies a peer's transactions through `apply_tx` WITHOUT going
                // through `validate_tx`, so a Byzantine block producer could
                // otherwise smuggle a key-substitution registration past the
                // mempool check. Re-check here so the invariant holds on every
                // path that mutates the registry.
                self.check_register_continuity(reg)?;

                let vk = HybridVerifyingKey::from_bytes(&reg.verifying_key)
                    .map_err(|e| BlockchainError::InvalidTransaction(format!("Invalid VK: {e}")))?;

                let node_info = NodePublicInfo {
                    id: reg.node_id,
                    crypto_type: reg.crypto_type,
                    classical_pk_bytes: reg.classical_pk.clone(),
                    pqc_pk_bytes: reg.pqc_pk.clone(),
                    verifying_key_hash: Some(
                        sha2::Sha256::digest(&reg.verifying_key).to_vec(),
                    ),
                };

                self.node_registry.insert(
                    reg.node_id,
                    RegisteredNode {
                        info: node_info,
                        verifying_key: vk,
                        listen_addr: reg.listen_addr.clone(),
                        registered_at_block: current_block,
                    },
                );

                log::info!(
                    "Node {} registered at block {} (type: {:?}, addr: {}) tx_hash={}",
                    reg.node_id,
                    current_block,
                    reg.crypto_type,
                    reg.listen_addr,
                    hex::encode(tx.tx_hash()),
                );
            }
            Transaction::AnchorCircuit(anchor) => {
                self.circuit_registry
                    .insert(anchor.circuit_id, anchor.clone());

                log::info!(
                    "Circuit {} anchored at block {} ({} nodes, {:.0}% PQC)",
                    hex::encode(&anchor.circuit_id[..8]),
                    current_block,
                    anchor.node_ids.len(),
                    anchor.pqc_ratio * 100.0,
                );
            }
            Transaction::SendMessage(msg) => {
                self.message_log.insert(msg.message_hash, msg.clone());

                log::debug!(
                    "Message {} anchored at block {}",
                    hex::encode(&msg.message_hash[..8]),
                    current_block,
                );
            }
        }
        Ok(())
    }

    /// Get all registered nodes (for circuit building and queries).
    pub fn registered_nodes(&self) -> Vec<&RegisteredNode> {
        self.node_registry.values().collect()
    }

    /// Get a node's verifying key by ID.
    pub fn get_verifying_key(&self, node_id: NodeId) -> Option<&HybridVerifyingKey> {
        self.node_registry
            .get(&node_id)
            .map(|n| &n.verifying_key)
    }

    /// Get registered node info in serializable form.
    pub fn registered_node_infos(&self) -> Vec<RegisteredNodeInfo> {
        self.node_registry
            .values()
            .map(RegisteredNodeInfo::from)
            .collect()
    }

    /// Count nodes by crypto type.
    pub fn node_counts(&self) -> (usize, usize, usize) {
        let mut classical = 0usize;
        let mut pqc = 0usize;
        let mut hybrid = 0usize;
        for node in self.node_registry.values() {
            match node.info.crypto_type {
                NodeCryptoTypeTag::Classical => classical += 1,
                NodeCryptoTypeTag::Pqc => pqc += 1,
                NodeCryptoTypeTag::Hybrid => hybrid += 1,
            }
        }
        (classical, pqc, hybrid)
    }
}

impl Default for ChainState {
    fn default() -> Self {
        Self::new()
    }
}

// Need this import for the Sha256 usage in apply_tx
use sha2::Digest as _;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::transaction::RegisterNodeTx;
    use crate::crypto::hybrid_sig::HybridSigningKey;

    fn make_register_tx(
        sk: &HybridSigningKey,
        node_id: NodeId,
    ) -> Transaction {
        make_register_tx_with_classical_pk(sk, node_id, vec![0u8; 32])
    }

    /// Build a self-signed RegisterNode tx with caller-chosen X25519 material.
    /// Lets tests rotate a node's key material while keeping (or changing) the
    /// long-term identity key embedded in `sk`.
    fn make_register_tx_with_classical_pk(
        sk: &HybridSigningKey,
        node_id: NodeId,
        classical_pk: Vec<u8>,
    ) -> Transaction {
        let vk = sk.verifying_key();
        let mut reg = RegisterNodeTx {
            node_id,
            crypto_type: NodeCryptoTypeTag::Classical,
            classical_pk,
            pqc_pk: None,
            verifying_key: vk.to_bytes(),
            listen_addr: format!("127.0.0.1:{}", 8000 + node_id),
            timestamp: 1000,
            signature: vec![],
        };
        let body = reg.signable_bytes();
        let sig = sk.sign(&body).unwrap();
        reg.signature = sig.to_bytes();
        Transaction::RegisterNode(reg)
    }

    #[test]
    fn test_register_node_applies() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut state = ChainState::new();
        let tx = make_register_tx(&sk, 42);

        state.validate_tx(&tx).unwrap();
        state.apply_tx(&tx, 1).unwrap();

        assert_eq!(state.node_registry.len(), 1);
        assert!(state.node_registry.contains_key(&42));
        assert!(state.get_verifying_key(42).is_some());
    }

    #[test]
    fn test_duplicate_node_key_rotation() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut state = ChainState::new();
        let tx = make_register_tx(&sk, 1);

        state.validate_tx(&tx).unwrap();
        state.apply_tx(&tx, 1).unwrap();
        assert_eq!(state.node_registry.len(), 1);

        // Threat-adaptive reconfiguration: re-registration under the SAME
        // long-term identity key is accepted (overwrites, not duplicates).
        let tx2 = make_register_tx(&sk, 1);
        assert!(
            state.validate_tx(&tx2).is_ok(),
            "Same-key re-registration must be accepted"
        );
        state.apply_tx(&tx2, 2).unwrap();
        // Still only one node entry — overwritten, not duplicated
        assert_eq!(state.node_registry.len(), 1);
    }

    /// Legitimate cryptographic-agility re-key: the threat-adaptive path in
    /// `node_process.rs` rotates a node's X25519/ML-KEM material but re-signs
    /// with the SAME long-term `HybridSigningKey`. Such a re-registration must
    /// still be accepted, and the new key material must take effect.
    #[test]
    fn test_rekey_same_identity_key_accepted() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut state = ChainState::new();

        let tx1 = make_register_tx_with_classical_pk(&sk, 7, vec![0xAAu8; 32]);
        state.validate_tx(&tx1).unwrap();
        state.apply_tx(&tx1, 1).unwrap();

        // Re-key: different X25519 material, but signed by the same identity key.
        let tx2 = make_register_tx_with_classical_pk(&sk, 7, vec![0xBBu8; 32]);
        state
            .validate_tx(&tx2)
            .expect("Re-key under the same identity key must be accepted");
        state.apply_tx(&tx2, 2).unwrap();

        assert_eq!(state.node_registry.len(), 1);
        // The rotated key material is now what the registry serves.
        let node = state.node_registry.get(&7).unwrap();
        assert_eq!(node.info.classical_pk_bytes, vec![0xBBu8; 32]);
    }

    /// Registry-poisoning / key-substitution guard: once a node_id is bound to
    /// an identity key, a re-registration carrying a DIFFERENT verifying key
    /// must be rejected even though it is self-signed by that different key.
    /// Otherwise an attacker could overwrite an honest relay's X25519/ML-KEM
    /// keys and decrypt onion layers addressed to it.
    #[test]
    fn test_key_substitution_rejected() {
        let honest = HybridSigningKey::generate().unwrap();
        let attacker = HybridSigningKey::generate().unwrap();
        let mut state = ChainState::new();

        let honest_tx = make_register_tx_with_classical_pk(&honest, 3, vec![0x11u8; 32]);
        state.validate_tx(&honest_tx).unwrap();
        state.apply_tx(&honest_tx, 1).unwrap();

        // Attacker self-signs a registration for the SAME node_id with their
        // own key and key material. The payload's signature is internally
        // valid, so verify_signature() alone would pass — the continuity check
        // must reject it.
        let attack_tx = make_register_tx_with_classical_pk(&attacker, 3, vec![0x22u8; 32]);
        let err = state
            .validate_tx(&attack_tx)
            .expect_err("Key substitution on an existing node_id must be rejected");
        assert!(
            matches!(err, BlockchainError::InvalidTransaction(_)),
            "Expected InvalidTransaction, got {err:?}"
        );

        // The honest node's identity and key material remain untouched.
        let node = state.node_registry.get(&3).unwrap();
        assert_eq!(node.info.classical_pk_bytes, vec![0x11u8; 32]);
        assert_eq!(
            node.verifying_key.to_bytes(),
            honest.verifying_key().to_bytes(),
            "Honest relay's verifying key must be unchanged"
        );
    }

    /// `apply_tx` is the path a peer's block takes via `receive_block`, which
    /// does NOT run `validate_tx`. The identity-continuity invariant must hold
    /// there too, so a Byzantine block producer cannot smuggle a key
    /// substitution past the mempool check.
    #[test]
    fn test_key_substitution_rejected_on_apply() {
        let honest = HybridSigningKey::generate().unwrap();
        let attacker = HybridSigningKey::generate().unwrap();
        let mut state = ChainState::new();

        let honest_tx = make_register_tx_with_classical_pk(&honest, 5, vec![0x11u8; 32]);
        state.apply_tx(&honest_tx, 1).unwrap();

        // Apply (not just validate) an attacker re-registration for node 5.
        let attack_tx = make_register_tx_with_classical_pk(&attacker, 5, vec![0x22u8; 32]);
        let err = state
            .apply_tx(&attack_tx, 2)
            .expect_err("apply_tx must reject key substitution on an existing node_id");
        assert!(
            matches!(err, BlockchainError::InvalidTransaction(_)),
            "Expected InvalidTransaction, got {err:?}"
        );

        // Registry still holds the honest relay's keys.
        let node = state.node_registry.get(&5).unwrap();
        assert_eq!(node.info.classical_pk_bytes, vec![0x11u8; 32]);
        assert_eq!(
            node.verifying_key.to_bytes(),
            honest.verifying_key().to_bytes(),
        );

        // A same-identity re-key still applies cleanly on this path.
        let rekey_tx = make_register_tx_with_classical_pk(&honest, 5, vec![0x33u8; 32]);
        state
            .apply_tx(&rekey_tx, 3)
            .expect("Same-identity re-key must apply on the block path");
        assert_eq!(
            state.node_registry.get(&5).unwrap().info.classical_pk_bytes,
            vec![0x33u8; 32]
        );
    }

    #[test]
    fn test_node_counts() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut state = ChainState::new();

        // Register 3 classical nodes
        for i in 0..3 {
            let tx = make_register_tx(&sk, i);
            state.validate_tx(&tx).unwrap();
            state.apply_tx(&tx, 1).unwrap();
        }

        let (cl, pqc, hybrid) = state.node_counts();
        assert_eq!(cl, 3);
        assert_eq!(pqc, 0);
        assert_eq!(hybrid, 0);
    }

    #[test]
    fn test_threat_level_intervals() {
        assert_eq!(ThreatLevel::Low.pqc_interval(), 4);
        assert_eq!(ThreatLevel::Medium.pqc_interval(), 3);
        assert_eq!(ThreatLevel::High.pqc_interval(), 2);
        assert_eq!(ThreatLevel::Critical.pqc_interval(), 1);
    }

    #[test]
    fn test_registered_node_infos() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut state = ChainState::new();

        for i in 0..3 {
            let tx = make_register_tx(&sk, i);
            state.validate_tx(&tx).unwrap();
            state.apply_tx(&tx, 1).unwrap();
        }

        let infos = state.registered_node_infos();
        assert_eq!(infos.len(), 3);
    }
}
