//! Block and block header structures for the quantum-resilient blockchain.
//!
//! Each block contains:
//! - A header with metadata, validator identity, and hybrid signature
//! - A list of transactions
//! - A Merkle root computed from the transaction hashes
//!
//! ## Block Hash
//!
//! The block hash is computed as:
//! ```text
//! SHA-256(block_number ∥ prev_hash ∥ merkle_root ∥ timestamp ∥ validator_id ∥ validator_vk)
//! ```
//! The signature is excluded to avoid circularity (can't sign something
//! that includes the signature).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::blockchain::merkle::MerkleTree;
use crate::blockchain::transaction::Transaction;
use crate::crypto::hybrid_sig::{hybrid_verify, HybridSignature, HybridSigningKey, HybridVerifyingKey};
use crate::error::{BlockchainError, BlockchainResult};
use crate::onion::node::NodeId;

/// SHA-256 hash of a block header (32 bytes).
pub type BlockHash = [u8; 32];

/// Block header containing metadata and the validator's hybrid signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Sequential block number (0 = genesis)
    pub block_number: u64,
    /// Hash of the previous block (all zeros for genesis)
    pub prev_hash: BlockHash,
    /// Merkle root of all transaction hashes in this block
    pub merkle_root: [u8; 32],
    /// Unix timestamp in milliseconds
    pub timestamp: i64,
    /// Node ID of the validator who produced this block
    pub validator_id: NodeId,
    /// Serialized HybridVerifyingKey of the validator
    pub validator_vk: Vec<u8>,
    /// Serialized HybridSignature over the block hash
    pub signature: Vec<u8>,
}

/// A complete block: header + transactions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Create a new unsigned block.
    ///
    /// The Merkle root is computed from the transaction hashes.
    /// Call `sign()` to add the validator's hybrid signature.
    pub fn new(
        block_number: u64,
        prev_hash: BlockHash,
        transactions: Vec<Transaction>,
        timestamp: i64,
        validator_id: NodeId,
        validator_vk: &HybridVerifyingKey,
    ) -> Self {
        let tx_hashes: Vec<[u8; 32]> = transactions.iter().map(|tx| tx.tx_hash()).collect();
        let merkle_tree = MerkleTree::from_tx_hashes(&tx_hashes);

        Self {
            header: BlockHeader {
                block_number,
                prev_hash,
                merkle_root: merkle_tree.root(),
                timestamp,
                validator_id,
                validator_vk: validator_vk.to_bytes(),
                signature: vec![], // unsigned
            },
            transactions,
        }
    }

    /// Compute the block hash (excludes signature to avoid circularity).
    ///
    /// Hash = SHA-256(block_number ∥ prev_hash ∥ merkle_root ∥ timestamp ∥ validator_id ∥ validator_vk)
    pub fn hash(&self) -> BlockHash {
        let mut hasher = Sha256::new();
        hasher.update(self.header.block_number.to_be_bytes());
        hasher.update(self.header.prev_hash);
        hasher.update(self.header.merkle_root);
        hasher.update(self.header.timestamp.to_be_bytes());
        hasher.update(self.header.validator_id.to_be_bytes());
        hasher.update(&self.header.validator_vk);
        hasher.finalize().into()
    }

    /// Sign the block with the validator's hybrid signing key.
    pub fn sign(&mut self, signing_key: &HybridSigningKey) -> BlockchainResult<()> {
        let hash = self.hash();
        let sig = signing_key
            .sign(&hash)
            .map_err(BlockchainError::Crypto)?;
        self.header.signature = sig.to_bytes();

        log::info!(
            "Block #{} signed by validator {} (sig: {} bytes)",
            self.header.block_number,
            self.header.validator_id,
            self.header.signature.len(),
        );

        Ok(())
    }

    /// Verify the block's hybrid signature.
    pub fn verify_signature(&self) -> BlockchainResult<()> {
        if self.header.signature.is_empty() {
            return Err(BlockchainError::InvalidBlock("Block is unsigned".into()));
        }

        let vk = HybridVerifyingKey::from_bytes(&self.header.validator_vk)
            .map_err(|e| BlockchainError::InvalidBlock(format!("Invalid validator VK: {e}")))?;

        let sig = HybridSignature::from_bytes(&self.header.signature)
            .map_err(|e| BlockchainError::InvalidBlock(format!("Invalid block signature: {e}")))?;

        let hash = self.hash();
        hybrid_verify(&hash, &sig, &vk)
            .map_err(|e| BlockchainError::InvalidBlock(format!("Block signature invalid: {e}")))?;

        Ok(())
    }

    /// Generate the full Merkle Tree for this block's transactions.
    pub fn merkle_tree(&self) -> MerkleTree {
        let tx_hashes: Vec<[u8; 32]> = self.transactions.iter().map(|tx| tx.tx_hash()).collect();
        MerkleTree::from_tx_hashes(&tx_hashes)
    }

    /// Verify the Merkle root matches the transactions.
    pub fn verify_merkle_root(&self) -> bool {
        self.merkle_tree().root() == self.header.merkle_root
    }

    /// Full block validation: signature + merkle root + prev_hash linkage.
    ///
    /// The deterministic genesis block (block 0 with empty signature) is
    /// trusted by convention and skips signature verification.
    pub fn validate(&self, expected_prev_hash: &BlockHash) -> BlockchainResult<()> {
        // Check prev_hash linkage
        if &self.header.prev_hash != expected_prev_hash {
            return Err(BlockchainError::InvalidBlock(format!(
                "prev_hash mismatch: expected {}, got {}",
                hex::encode(expected_prev_hash),
                hex::encode(self.header.prev_hash),
            )));
        }

        // Verify Merkle root
        if !self.verify_merkle_root() {
            return Err(BlockchainError::InvalidBlock(
                "Merkle root does not match transactions".into(),
            ));
        }

        // Skip signature verification for deterministic genesis (empty sig + VK)
        if self.header.block_number == 0 && self.header.signature.is_empty() {
            return Ok(());
        }

        // Verify hybrid signature
        self.verify_signature()?;

        Ok(())
    }

    /// Create the genesis block (block 0) signed by a specific validator.
    ///
    /// The genesis block has prev_hash = [0; 32], no transactions,
    /// and is signed by the provided genesis validator key.
    pub fn genesis(
        signing_key: &HybridSigningKey,
        validator_id: NodeId,
    ) -> BlockchainResult<Self> {
        let vk = signing_key.verifying_key();
        let timestamp = chrono::Utc::now().timestamp_millis();

        let mut block = Self::new(
            0,
            [0u8; 32],
            vec![],
            timestamp,
            validator_id,
            &vk,
        );

        block.sign(signing_key)?;

        log::info!("Genesis block created (hash: {})", hex::encode(block.hash()));

        Ok(block)
    }

    /// Create a deterministic genesis block that is identical across all nodes.
    ///
    /// Uses a fixed timestamp and empty validator identity so every node
    /// independently produces the exact same genesis block. This is the
    /// "shared starting point" for the network.
    pub fn deterministic_genesis() -> Self {
        let genesis_timestamp: i64 = 0; // epoch
        let genesis_validator_id: NodeId = 0;
        // Empty VK and signature — genesis is trusted by convention
        Self {
            header: BlockHeader {
                block_number: 0,
                prev_hash: [0u8; 32],
                merkle_root: [0u8; 32], // no transactions
                timestamp: genesis_timestamp,
                validator_id: genesis_validator_id,
                validator_vk: vec![],
                signature: vec![],
            },
            transactions: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::transaction::SendMessageTx;

    fn make_test_block(
        signing_key: &HybridSigningKey,
        block_number: u64,
        prev_hash: BlockHash,
    ) -> Block {
        let vk = signing_key.verifying_key();
        let timestamp = 1000 + block_number as i64;

        // Create some test transactions
        let txs = vec![Transaction::SendMessage(SendMessageTx {
            message_hash: [block_number as u8; 32],
            circuit_id: [0u8; 32],
            sender_node_id: 0,
            timestamp,
        })];

        let mut block = Block::new(block_number, prev_hash, txs, timestamp, 0, &vk);
        block.sign(signing_key).unwrap();
        block
    }

    #[test]
    fn test_genesis_block() {
        let sk = HybridSigningKey::generate().unwrap();
        let block = Block::genesis(&sk, 0).unwrap();

        assert_eq!(block.header.block_number, 0);
        assert_eq!(block.header.prev_hash, [0u8; 32]);
        assert!(block.transactions.is_empty());
        assert!(!block.header.signature.is_empty());

        block.verify_signature().expect("Genesis sig should verify");
    }

    #[test]
    fn test_block_hash_deterministic() {
        let sk = HybridSigningKey::generate().unwrap();
        let block = make_test_block(&sk, 1, [0u8; 32]);
        assert_eq!(block.hash(), block.hash());
    }

    #[test]
    fn test_block_sign_verify() {
        let sk = HybridSigningKey::generate().unwrap();
        let block = make_test_block(&sk, 1, [0u8; 32]);
        block.verify_signature().expect("Signature should verify");
    }

    #[test]
    fn test_block_merkle_root_valid() {
        let sk = HybridSigningKey::generate().unwrap();
        let block = make_test_block(&sk, 1, [0u8; 32]);
        assert!(block.verify_merkle_root(), "Merkle root should match");
    }

    #[test]
    fn test_block_full_validation() {
        let sk = HybridSigningKey::generate().unwrap();
        let genesis = Block::genesis(&sk, 0).unwrap();
        let genesis_hash = genesis.hash();

        let block1 = make_test_block(&sk, 1, genesis_hash);
        block1
            .validate(&genesis_hash)
            .expect("Block 1 should validate against genesis");
    }

    #[test]
    fn test_block_wrong_prev_hash_rejects() {
        let sk = HybridSigningKey::generate().unwrap();
        let block = make_test_block(&sk, 1, [0u8; 32]);
        let wrong_prev = [1u8; 32];
        assert!(
            block.validate(&wrong_prev).is_err(),
            "Wrong prev_hash must reject"
        );
    }

    #[test]
    fn test_chain_of_3_blocks() {
        let sk = HybridSigningKey::generate().unwrap();

        let genesis = Block::genesis(&sk, 0).unwrap();
        let block1 = make_test_block(&sk, 1, genesis.hash());
        let block2 = make_test_block(&sk, 2, block1.hash());

        genesis.verify_signature().unwrap();
        block1.validate(&genesis.hash()).unwrap();
        block2.validate(&block1.hash()).unwrap();
    }
}
