//! Blockchain lifecycle management: genesis, block production, validation, and queries.
//!
//! The `Blockchain` struct is the top-level coordinator that ties together:
//! - Block storage (ordered list of blocks)
//! - Chain state (node registry, circuit audit trail, message log)
//! - PoA consensus (round-robin validator rotation)
//! - Pending transaction pool
//!
//! ## Lifecycle
//!
//! 1. `Blockchain::new()` creates the chain with a genesis block
//! 2. `add_transaction()` validates and queues transactions
//! 3. `produce_block()` creates a new block from pending transactions
//! 4. `receive_block()` validates and appends externally-received blocks

use crate::blockchain::block::{Block, BlockHash};
use crate::blockchain::consensus::PoAConsensus;
use crate::blockchain::merkle::{MerkleProof, MerkleTree};
use crate::blockchain::state::ChainState;
use crate::blockchain::transaction::Transaction;
use crate::crypto::hybrid_sig::HybridSigningKey;
use crate::error::{BlockchainError, BlockchainResult};
use crate::onion::node::NodeId;

/// The main blockchain struct coordinating all components.
pub struct Blockchain {
    /// All blocks in the chain, from genesis (index 0) onwards.
    pub blocks: Vec<Block>,
    /// Current chain state derived from all applied transactions.
    pub state: ChainState,
    /// PoA consensus tracking validator rotation.
    pub consensus: PoAConsensus,
    /// Transactions waiting to be included in the next block.
    pub pending_txs: Vec<Transaction>,
}

impl Blockchain {
    /// Create a new blockchain with a signed genesis block.
    ///
    /// The genesis validator signs block 0 with their hybrid key.
    /// The genesis block has no transactions and prev_hash = [0; 32].
    /// Use this for single-process testing where one key controls genesis.
    pub fn new(
        genesis_signing_key: &HybridSigningKey,
        genesis_validator_id: NodeId,
    ) -> BlockchainResult<Self> {
        let genesis = Block::genesis(genesis_signing_key, genesis_validator_id)?;

        log::info!(
            "Blockchain initialized with genesis block (hash: {})",
            hex::encode(genesis.hash()),
        );

        Ok(Self {
            blocks: vec![genesis],
            state: ChainState::new(),
            consensus: PoAConsensus::new(),
            pending_txs: Vec::new(),
        })
    }

    /// Create a new blockchain with a deterministic genesis block.
    ///
    /// All nodes in the network produce the identical genesis block,
    /// so they share the same chain starting point.
    pub fn new_with_deterministic_genesis() -> Self {
        let genesis = Block::deterministic_genesis();

        log::info!(
            "Blockchain initialized with deterministic genesis (hash: {})",
            hex::encode(genesis.hash()),
        );

        Self {
            blocks: vec![genesis],
            state: ChainState::new(),
            consensus: PoAConsensus::new(),
            pending_txs: Vec::new(),
        }
    }

    /// Add a transaction to the pending pool after validation.
    pub fn add_transaction(&mut self, tx: Transaction) -> BlockchainResult<()> {
        self.state.validate_tx(&tx)?;
        self.pending_txs.push(tx);
        Ok(())
    }

    /// Produce a new block from pending transactions.
    ///
    /// The block is signed by the provided signing key. The caller
    /// should check that it's their turn via `is_my_turn()` first.
    pub fn produce_block(
        &mut self,
        signing_key: &HybridSigningKey,
        validator_id: NodeId,
    ) -> BlockchainResult<Block> {
        let block_number = self.height();

        // Check if this validator is allowed to produce this block
        // (skip for block 1 if no validators are registered yet — bootstrap)
        if self.consensus.validator_count() > 0
            && !self.consensus.is_valid_proposer(block_number, validator_id)
        {
            let expected = self
                .consensus
                .validator_for_block(block_number)
                .unwrap_or(0);
            return Err(BlockchainError::WrongValidator {
                expected,
                actual: validator_id,
            });
        }

        let prev_hash = self.tip_hash();
        let timestamp = chrono::Utc::now().timestamp_millis();
        let vk = signing_key.verifying_key();

        // Take pending transactions
        let txs = std::mem::take(&mut self.pending_txs);
        let tx_count = txs.len();

        // Create and sign the block
        let mut block = Block::new(block_number, prev_hash, txs, timestamp, validator_id, &vk);
        block.sign(signing_key)?;

        // Apply transactions to state
        for tx in &block.transactions {
            self.state.apply_tx(tx, block_number)?;

            // If it's a RegisterNode, add to consensus
            if let Transaction::RegisterNode(reg) = tx {
                self.consensus.add_validator(reg.node_id);
            }
        }

        self.state.height = block_number + 1;
        self.blocks.push(block.clone());

        log::info!(
            "Block #{} produced by validator {} ({} txs, hash: {})",
            block_number,
            validator_id,
            tx_count,
            hex::encode(block.hash()),
        );

        Ok(block)
    }

    /// Validate and append an externally-received block.
    pub fn receive_block(&mut self, block: Block) -> BlockchainResult<()> {
        let expected_number = self.height();
        if block.header.block_number != expected_number {
            return Err(BlockchainError::InvalidBlock(format!(
                "Expected block #{}, got #{}",
                expected_number, block.header.block_number,
            )));
        }

        // Full validation
        let prev_hash = self.tip_hash();
        block.validate(&prev_hash)?;

        // Check consensus (skip if bootstrapping)
        if self.consensus.validator_count() > 0
            && !self
                .consensus
                .is_valid_proposer(block.header.block_number, block.header.validator_id)
        {
            let expected = self
                .consensus
                .validator_for_block(block.header.block_number)
                .unwrap_or(0);
            return Err(BlockchainError::WrongValidator {
                expected,
                actual: block.header.validator_id,
            });
        }

        // Apply transactions to state
        for tx in &block.transactions {
            self.state.apply_tx(tx, block.header.block_number)?;

            if let Transaction::RegisterNode(reg) = tx {
                self.consensus.add_validator(reg.node_id);
            }
        }

        self.state.height = block.header.block_number + 1;
        self.blocks.push(block);

        Ok(())
    }

    /// Get the hash of the latest block (chain tip).
    pub fn tip_hash(&self) -> BlockHash {
        self.blocks
            .last()
            .map(|b| b.hash())
            .unwrap_or([0u8; 32])
    }

    /// Get the current chain height (number of blocks).
    pub fn height(&self) -> u64 {
        self.blocks.len() as u64
    }

    /// Check if it's a given validator's turn to produce the next block.
    pub fn is_my_turn(&self, node_id: NodeId) -> bool {
        if self.consensus.validator_count() == 0 {
            return true; // bootstrapping
        }
        self.consensus.is_valid_proposer(self.height(), node_id)
    }

    /// Get a Merkle proof for a transaction in a specific block.
    pub fn merkle_proof(
        &self,
        block_number: u64,
        tx_index: usize,
    ) -> Option<MerkleProof> {
        let block = self.blocks.get(block_number as usize)?;
        let tx_hashes: Vec<[u8; 32]> = block.transactions.iter().map(|tx| tx.tx_hash()).collect();
        let tree = MerkleTree::from_tx_hashes(&tx_hashes);
        tree.proof(tx_index)
    }

    /// Get the block at a given height.
    pub fn get_block(&self, block_number: u64) -> Option<&Block> {
        self.blocks.get(block_number as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::transaction::{RegisterNodeTx, SendMessageTx, AnchorCircuitTx};
    use crate::onion::node::NodeCryptoTypeTag;
    use sha2::{Digest, Sha256};

    fn make_register_tx(
        sk: &HybridSigningKey,
        node_id: NodeId,
    ) -> Transaction {
        let vk = sk.verifying_key();
        let mut reg = RegisterNodeTx {
            node_id,
            crypto_type: NodeCryptoTypeTag::Classical,
            classical_pk: vec![0u8; 32],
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
    fn test_genesis_chain() {
        let sk = HybridSigningKey::generate().unwrap();
        let chain = Blockchain::new(&sk, 0).unwrap();

        assert_eq!(chain.height(), 1); // genesis is block 0
        assert_eq!(chain.blocks.len(), 1);
        assert_eq!(chain.blocks[0].header.block_number, 0);
    }

    #[test]
    fn test_register_nodes_and_produce_blocks() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut chain = Blockchain::new(&sk, 0).unwrap();

        // Register 3 nodes in block 1
        for i in 0..3 {
            chain.add_transaction(make_register_tx(&sk, i)).unwrap();
        }
        let block1 = chain.produce_block(&sk, 0).unwrap();
        assert_eq!(block1.header.block_number, 1);
        assert_eq!(block1.transactions.len(), 3);
        assert_eq!(chain.state.node_registry.len(), 3);
        assert_eq!(chain.consensus.validator_count(), 3);

        // Block 2: validator 1's turn (round-robin: 2 % 3 = 2 → node 2)
        let block2 = chain.produce_block(&sk, 2).unwrap();
        assert_eq!(block2.header.block_number, 2);
    }

    #[test]
    fn test_wrong_validator_rejected() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut chain = Blockchain::new(&sk, 0).unwrap();

        // Register 2 validators
        chain.add_transaction(make_register_tx(&sk, 0)).unwrap();
        chain.add_transaction(make_register_tx(&sk, 1)).unwrap();
        chain.produce_block(&sk, 0).unwrap(); // block 1, any validator OK (bootstrap)

        // Block 2: validator_for_block(2) = validators[2 % 2] = validators[0] = 0
        let result = chain.produce_block(&sk, 1); // wrong validator
        assert!(result.is_err());
    }

    #[test]
    fn test_chain_integrity() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut chain = Blockchain::new(&sk, 0).unwrap();

        // Register a node
        chain.add_transaction(make_register_tx(&sk, 0)).unwrap();
        chain.produce_block(&sk, 0).unwrap();

        // Produce 5 more blocks
        for _ in 0..5 {
            chain.produce_block(&sk, 0).unwrap();
        }

        assert_eq!(chain.height(), 7); // genesis + 6

        // Verify chain linkage
        for i in 1..chain.blocks.len() {
            let prev_hash = chain.blocks[i - 1].hash();
            assert_eq!(
                chain.blocks[i].header.prev_hash, prev_hash,
                "Block {} prev_hash should match block {} hash",
                i,
                i - 1,
            );
            chain.blocks[i].verify_signature().unwrap();
        }
    }

    #[test]
    fn test_anchor_circuit_and_send_message() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut chain = Blockchain::new(&sk, 0).unwrap();

        // Register 3 nodes
        for i in 0..3 {
            chain.add_transaction(make_register_tx(&sk, i)).unwrap();
        }
        chain.produce_block(&sk, 0).unwrap();

        // Anchor a circuit
        let mut anchor = AnchorCircuitTx {
            circuit_id: [42u8; 32],
            node_ids: vec![0, 1, 2],
            pqc_node_count: 1,
            pqc_ratio: 1.0 / 3.0,
            creator_node_id: 0,
            timestamp: 2000,
            signature: vec![],
        };
        let body = anchor.signable_bytes();
        let sig = sk.sign(&body).unwrap();
        anchor.signature = sig.to_bytes();

        chain
            .add_transaction(Transaction::AnchorCircuit(anchor))
            .unwrap();

        // Produce block 2 so the circuit is applied to state
        // Block 2: validators[2%3] = validator 2
        chain.produce_block(&sk, 2).unwrap();

        // Send a message (circuit now exists in state)
        chain
            .add_transaction(Transaction::SendMessage(SendMessageTx {
                message_hash: Sha256::digest(b"Hello").into(),
                circuit_id: [42u8; 32],
                sender_node_id: 0,
                timestamp: 3000,
            }))
            .unwrap();

        // Block 3: validators[3%3] = validator 0
        chain.produce_block(&sk, 0).unwrap();

        assert_eq!(chain.state.circuit_registry.len(), 1);
        assert_eq!(chain.state.message_log.len(), 1);
    }

    #[test]
    fn test_merkle_proof_for_transaction() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut chain = Blockchain::new(&sk, 0).unwrap();

        // Register 3 nodes in block 1
        for i in 0..3 {
            chain.add_transaction(make_register_tx(&sk, i)).unwrap();
        }
        chain.produce_block(&sk, 0).unwrap();

        // Get Merkle proof for the first transaction in block 1
        let proof = chain.merkle_proof(1, 0).expect("Proof should exist");
        let block = chain.get_block(1).unwrap();
        let tx_hash = block.transactions[0].tx_hash();

        assert!(
            proof.verify(tx_hash, block.header.merkle_root),
            "Merkle proof should verify"
        );
    }

    #[test]
    fn test_full_lifecycle_7_nodes() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut chain = Blockchain::new(&sk, 0).unwrap();

        // Register 7 nodes
        for i in 0..7 {
            chain.add_transaction(make_register_tx(&sk, i)).unwrap();
        }
        chain.produce_block(&sk, 0).unwrap(); // block 1

        assert_eq!(chain.state.node_registry.len(), 7);
        assert_eq!(chain.consensus.validator_count(), 7);

        // Produce 7 blocks (full rotation)
        for block_num in 2..9u64 {
            let validator = chain
                .consensus
                .validator_for_block(block_num)
                .expect("Should have a validator");
            chain.produce_block(&sk, validator).unwrap();
        }

        assert_eq!(chain.height(), 9);

        // Verify all blocks
        for i in 1..chain.blocks.len() {
            let prev_hash = chain.blocks[i - 1].hash();
            chain.blocks[i].validate(&prev_hash).unwrap();
        }
    }
}
