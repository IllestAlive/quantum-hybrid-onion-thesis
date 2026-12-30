//! Transaction types for the quantum-resilient blockchain.
//!
//! Five transaction types form the core state transitions:
//!
//! - **RegisterNode**: A node joins the network, publishing its public keys
//! - **GrantValidator**: The genesis signer admits a registered relay to PoA
//! - **PolicyUpdate**: The genesis signer changes the relay policy
//! - **AnchorCircuit**: An onion circuit is recorded for audit purposes
//! - **SendMessage**: A message hash is anchored (never the plaintext)
//!
//! Registrations, grants, policy updates and circuit anchors carry hybrid signatures. Message records
//! have no sender signature. Transaction hashes use SHA-256 over their JSON
//! serialization for Merkle tree inclusion.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::blockchain::state::ThreatLevel;
use crate::crypto::hybrid_sig::HybridSigningKey;
use crate::crypto::hybrid_sig::{hybrid_verify, HybridSignature, HybridVerifyingKey};
use crate::error::{BlockchainError, BlockchainResult};
use crate::onion::node::{NodeCryptoTypeTag, NodeId};

/// SHA-256 hash of a serialized transaction (32 bytes).
pub type TxHash = [u8; 32];

/// A blockchain transaction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Transaction {
    /// A node registers itself on-chain with its public keys.
    RegisterNode(RegisterNodeTx),
    /// An onion circuit is anchored for audit trail purposes.
    AnchorCircuit(AnchorCircuitTx),
    /// A message hash is recorded (plaintext is never stored on-chain).
    SendMessage(SendMessageTx),
    GrantValidator(ValidatorGrantTx),
    PolicyUpdate(PolicyUpdate),
}

/// The operator pins the long-lived signing identity for this run. Onion
/// encryption keys can change with policy without affecting the rotation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ValidatorGrantTx {
    pub node_id: NodeId,
    pub key_hash: [u8; 32],
    pub sequence: u64,
    pub timestamp: i64,
    pub signature: Vec<u8>,
}

impl ValidatorGrantTx {
    pub fn signable_bytes(&self, genesis: &[u8; 32]) -> Vec<u8> {
        serde_json::to_vec(&(
            "qho/validator-grant/v1",
            genesis,
            self.node_id,
            self.key_hash,
            self.sequence,
            self.timestamp,
        ))
        .expect("fixed grant fields")
    }

    pub(super) fn verify(&self, genesis: &[u8; 32], key: &[u8]) -> BlockchainResult<()> {
        let vk = HybridVerifyingKey::from_bytes(key)?;
        let sig = HybridSignature::from_bytes(&self.signature)?;
        hybrid_verify(&self.signable_bytes(genesis), &sig, &vk)?;
        Ok(())
    }
}

/// A policy only takes effect when its block commits. The v2 domain
/// keeps old off-chain admin messages out of the ledger.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyUpdate {
    pub sequence: u64,
    pub level: ThreatLevel,
    pub timestamp: i64,
    signature: Vec<u8>,
}

impl PolicyUpdate {
    fn body(&self, pin: [u8; 32]) -> Vec<u8> {
        serde_json::to_vec(&(
            "qho/policy/v2",
            pin,
            self.sequence,
            self.level,
            self.timestamp,
        ))
        .expect("fixed policy fields")
    }

    pub fn issue(
        genesis: &super::Block,
        previous: u64,
        level: ThreatLevel,
        key: &HybridSigningKey,
    ) -> BlockchainResult<Self> {
        let sequence = previous
            .checked_add(1)
            .ok_or_else(|| BlockchainError::StateError("Policy sequence exhausted".into()))?;
        let mut update = Self {
            sequence,
            level,
            timestamp: chrono::Utc::now().timestamp_millis(),
            signature: vec![],
        };
        update.signature = key.sign(&update.body(genesis.hash()))?.to_bytes();
        Ok(update)
    }

    pub(super) fn verify(&self, pin: [u8; 32], key: &[u8]) -> BlockchainResult<()> {
        let vk = HybridVerifyingKey::from_bytes(key)?;
        let sig = HybridSignature::from_bytes(&self.signature)?;
        if sig.serialized_size() != self.signature.len() {
            return Err(BlockchainError::InvalidTransaction(
                "Trailing policy signature data".into(),
            ));
        }
        hybrid_verify(&self.body(pin), &sig, &vk)?;
        Ok(())
    }
}

/// Node registration transaction.
///
/// When a node joins the network, it publishes its cryptographic identity:
/// classical public key, PQC public key (if applicable), hybrid verifying key,
/// and network address. The transaction is signed with the node's hybrid
/// signing key to prove ownership.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegisterNodeTx {
    pub node_id: NodeId,
    /// Positive, strictly increasing per relay. Signed together with the new keys.
    pub sequence: u64,
    pub crypto_type: NodeCryptoTypeTag,
    /// X25519 public key bytes (32 bytes, always present)
    pub classical_pk: Vec<u8>,
    /// ML-KEM-768 public key bytes (1184 bytes, PQC nodes only)
    pub pqc_pk: Option<Vec<u8>>,
    /// Serialized HybridVerifyingKey (ML-DSA-65 pk + ECDSA pk)
    pub verifying_key: Vec<u8>,
    /// Network listen address (e.g., "127.0.0.1:8001")
    pub listen_addr: String,
    /// Unix timestamp (milliseconds)
    pub timestamp: i64,
    /// Hybrid signature over the transaction body (excluding this field)
    pub signature: Vec<u8>,
}

/// Circuit anchoring transaction.
///
/// Records the metadata of an onion circuit on-chain for auditability.
/// The actual routing path is hashed — no traffic data is revealed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnchorCircuitTx {
    /// Unique circuit identifier (random 32 bytes)
    pub circuit_id: [u8; 32],
    /// Ordered list of node IDs in the circuit path
    pub node_ids: Vec<NodeId>,
    /// Number of PQC nodes in the circuit
    pub pqc_node_count: usize,
    /// Quantum resistance ratio (pqc_nodes / total_nodes)
    pub pqc_ratio: f64,
    /// Node that created the circuit
    pub creator_node_id: NodeId,
    /// Unix timestamp (milliseconds)
    pub timestamp: i64,
    /// Hybrid signature from the circuit creator
    pub signature: Vec<u8>,
}

/// Message anchoring transaction.
///
/// Records only the SHA-256 hash of a message that was routed through
/// the onion network. The blockchain is an audit trail, not a message store.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SendMessageTx {
    /// SHA-256 hash of the plaintext message
    pub message_hash: [u8; 32],
    /// Which circuit was used to route this message
    pub circuit_id: [u8; 32],
    /// Node that initiated the message
    pub sender_node_id: NodeId,
    /// Unix timestamp (milliseconds)
    pub timestamp: i64,
}

impl Transaction {
    /// Compute the SHA-256 hash of this transaction.
    ///
    /// The hash is computed over the full JSON serialization.
    /// This is used as the leaf hash in the block's Merkle tree.
    pub fn tx_hash(&self) -> TxHash {
        let bytes = serde_json::to_vec(self).expect("Transaction serialization should not fail");
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        hasher.finalize().into()
    }

    /// Get the timestamp of this transaction.
    pub fn timestamp(&self) -> i64 {
        match self {
            Transaction::RegisterNode(tx) => tx.timestamp,
            Transaction::AnchorCircuit(tx) => tx.timestamp,
            Transaction::SendMessage(tx) => tx.timestamp,
            Transaction::GrantValidator(tx) => tx.timestamp,
            Transaction::PolicyUpdate(tx) => tx.timestamp,
        }
    }
}

impl RegisterNodeTx {
    pub(crate) fn check_sequence(&self, last: u64) -> BlockchainResult<()> {
        if self.sequence <= last {
            return Err(BlockchainError::StaleRegistration {
                node_id: self.node_id,
                last,
                received: self.sequence,
            });
        }
        Ok(())
    }

    /// Create the signable body of this transaction (all fields except signature).
    ///
    /// This is what gets signed and verified.
    pub fn signable_bytes(&self) -> Vec<u8> {
        // Create a copy without the signature field for hashing
        let signable = serde_json::json!({
            "node_id": self.node_id,
            "sequence": self.sequence,
            "crypto_type": self.crypto_type,
            "classical_pk": hex::encode(&self.classical_pk),
            "pqc_pk": self.pqc_pk.as_ref().map(hex::encode),
            "verifying_key": hex::encode(&self.verifying_key),
            "listen_addr": self.listen_addr,
            "timestamp": self.timestamp,
        });
        serde_json::to_vec(&signable).expect("Signable serialization should not fail")
    }

    /// Verify the hybrid signature on this transaction.
    pub fn verify_signature(&self) -> BlockchainResult<()> {
        let vk = HybridVerifyingKey::from_bytes(&self.verifying_key).map_err(|e| {
            BlockchainError::InvalidTransaction(format!("Invalid verifying key: {e}"))
        })?;

        let sig = HybridSignature::from_bytes(&self.signature)
            .map_err(|e| BlockchainError::InvalidTransaction(format!("Invalid signature: {e}")))?;

        let body = self.signable_bytes();
        hybrid_verify(&body, &sig, &vk).map_err(|e| {
            BlockchainError::InvalidTransaction(format!("Signature verification failed: {e}"))
        })?;

        Ok(())
    }
}

impl AnchorCircuitTx {
    /// Create the signable body of this transaction.
    pub fn signable_bytes(&self) -> Vec<u8> {
        let signable = serde_json::json!({
            "circuit_id": hex::encode(self.circuit_id),
            "node_ids": self.node_ids,
            "pqc_node_count": self.pqc_node_count,
            "pqc_ratio": self.pqc_ratio,
            "creator_node_id": self.creator_node_id,
            "timestamp": self.timestamp,
        });
        serde_json::to_vec(&signable).expect("Signable serialization should not fail")
    }

    /// Verify the hybrid signature using a provided verifying key.
    pub fn verify_signature(&self, vk: &HybridVerifyingKey) -> BlockchainResult<()> {
        let sig = HybridSignature::from_bytes(&self.signature)
            .map_err(|e| BlockchainError::InvalidTransaction(format!("Invalid signature: {e}")))?;

        let body = self.signable_bytes();
        hybrid_verify(&body, &sig, vk).map_err(|e| {
            BlockchainError::InvalidTransaction(format!("Circuit anchor sig failed: {e}"))
        })?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hybrid_sig::HybridSigningKey;

    fn make_register_tx(signing_key: &HybridSigningKey, node_id: NodeId) -> RegisterNodeTx {
        let vk = signing_key.verifying_key();
        let mut tx = RegisterNodeTx {
            node_id,
            sequence: 1,
            crypto_type: NodeCryptoTypeTag::Classical,
            classical_pk: vec![0u8; 32],
            pqc_pk: None,
            verifying_key: vk.to_bytes(),
            listen_addr: format!("127.0.0.1:{}", 8000 + node_id),
            timestamp: 1000,
            signature: vec![],
        };
        let body = tx.signable_bytes();
        let sig = signing_key.sign(&body).unwrap();
        tx.signature = sig.to_bytes();
        tx
    }

    #[test]
    fn test_tx_hash_deterministic() {
        let sk = HybridSigningKey::generate().unwrap();
        let tx = Transaction::RegisterNode(make_register_tx(&sk, 1));
        let hash1 = tx.tx_hash();
        let hash2 = tx.tx_hash();
        assert_eq!(hash1, hash2, "Same tx must produce same hash");
    }

    #[test]
    fn test_tx_hash_unique() {
        let sk = HybridSigningKey::generate().unwrap();
        let tx1 = Transaction::RegisterNode(make_register_tx(&sk, 1));
        let tx2 = Transaction::RegisterNode(make_register_tx(&sk, 2));
        assert_ne!(
            tx1.tx_hash(),
            tx2.tx_hash(),
            "Different txs must produce different hashes"
        );
    }

    #[test]
    fn test_register_node_signature_roundtrip() {
        let sk = HybridSigningKey::generate().unwrap();
        let tx = make_register_tx(&sk, 42);
        tx.verify_signature()
            .expect("Valid signature should verify");
    }

    #[test]
    fn test_register_node_wrong_signature_rejects() {
        let sk1 = HybridSigningKey::generate().unwrap();
        let sk2 = HybridSigningKey::generate().unwrap();

        // Sign with sk1 but put sk2's verifying key
        let vk2 = sk2.verifying_key();
        let mut tx = RegisterNodeTx {
            node_id: 1,
            sequence: 1,
            crypto_type: NodeCryptoTypeTag::Classical,
            classical_pk: vec![0u8; 32],
            pqc_pk: None,
            verifying_key: vk2.to_bytes(),
            listen_addr: "127.0.0.1:8001".into(),
            timestamp: 1000,
            signature: vec![],
        };
        let body = tx.signable_bytes();
        let sig = sk1.sign(&body).unwrap(); // signed with wrong key
        tx.signature = sig.to_bytes();

        assert!(
            tx.verify_signature().is_err(),
            "Wrong key signature must be rejected"
        );
    }

    #[test]
    fn test_anchor_circuit_signature() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();

        let mut tx = AnchorCircuitTx {
            circuit_id: [42u8; 32],
            node_ids: vec![0, 1, 2, 3, 4, 5, 6],
            pqc_node_count: 2,
            pqc_ratio: 2.0 / 7.0,
            creator_node_id: 0,
            timestamp: 2000,
            signature: vec![],
        };
        let body = tx.signable_bytes();
        let sig = sk.sign(&body).unwrap();
        tx.signature = sig.to_bytes();

        tx.verify_signature(&vk)
            .expect("Circuit anchor signature should verify");
    }

    #[test]
    fn test_send_message_tx_hash() {
        let tx = Transaction::SendMessage(SendMessageTx {
            message_hash: Sha256::digest(b"Hello quantum world").into(),
            circuit_id: [1u8; 32],
            sender_node_id: 0,
            timestamp: 3000,
        });
        let hash = tx.tx_hash();
        assert_eq!(hash.len(), 32);
        assert_ne!(hash, [0u8; 32], "Hash should not be zero");
    }
}
