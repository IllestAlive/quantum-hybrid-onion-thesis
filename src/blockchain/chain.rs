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

use std::collections::HashSet;

use crate::blockchain::block::{Block, BlockHash};
use crate::blockchain::consensus::PoAConsensus;
use crate::blockchain::merkle::{MerkleProof, MerkleTree};
use crate::blockchain::state::ChainState;
use crate::blockchain::transaction::{RegisterNodeTx, Transaction, ValidatorGrantTx};
use crate::crypto::hybrid_sig::HybridSigningKey;
use crate::error::{BlockchainError, BlockchainResult};
use crate::onion::node::NodeId;

/// The main blockchain struct coordinating all components.
pub struct Blockchain {
    pub(crate) store: Option<crate::storage::Store>,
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
    /// Start a new network. Joining nodes pin this signed genesis at startup.
    pub fn new(
        genesis_signing_key: &HybridSigningKey,
        genesis_validator_id: NodeId,
    ) -> BlockchainResult<Self> {
        Self::from_trusted_genesis(Block::genesis(genesis_signing_key, genesis_validator_id)?)
    }

    /// The caller must obtain this block from a trusted source. A self-signature
    /// alone can't tell us which network we meant to join.
    pub fn from_trusted_genesis(genesis: Block) -> BlockchainResult<Self> {
        if genesis.header.block_number != 0
            || !genesis.transactions.is_empty()
            || genesis.header.signature.is_empty()
        {
            return Err(BlockchainError::InvalidBlock(
                "Expected a signed, empty genesis".into(),
            ));
        }
        genesis.validate(&[0; 32])?;
        let state = ChainState::with_bootstrap(
            genesis.header.validator_id,
            genesis.header.validator_vk.clone(),
            genesis.hash(),
        );
        let mut consensus = PoAConsensus::new();
        consensus.add_validator(genesis.header.validator_id);
        Ok(Self {
            store: None,
            blocks: vec![genesis],
            state,
            consensus,
            pending_txs: Vec::new(),
        })
    }

    fn pending_registration(&self, id: NodeId) -> Option<&RegisterNodeTx> {
        self.pending_txs.iter().rev().find_map(|tx| match tx {
            Transaction::RegisterNode(reg) if reg.node_id == id => Some(reg),
            _ => None,
        })
    }

    /// Two policy changes can arrive before the next block. Count both.
    pub fn next_registration_sequence(&self, id: NodeId) -> BlockchainResult<u64> {
        let last = self
            .pending_registration(id)
            .map(|reg| reg.sequence)
            .or_else(|| self.state.node_registry.get(&id).map(|node| node.sequence))
            .unwrap_or(0);
        last.checked_add(1).ok_or_else(|| {
            BlockchainError::StateError(format!("Registration sequence exhausted for node {id}"))
        })
    }

    fn last_grant_sequence(&self) -> u64 {
        self.pending_txs
            .iter()
            .rev()
            .find_map(|tx| match tx {
                Transaction::GrantValidator(g) => Some(g.sequence),
                _ => None,
            })
            .unwrap_or(self.state.grant_sequence)
    }

    /// Queue an operator-approved identity. The new turn only exists after commit.
    pub fn grant_validator(
        &mut self,
        signer: &HybridSigningKey,
        node_id: NodeId,
        key_hash: [u8; 32],
    ) -> BlockchainResult<u64> {
        let sequence = self.last_grant_sequence().checked_add(1).ok_or_else(|| {
            BlockchainError::StateError("Validator grant sequence exhausted".into())
        })?;
        let mut grant = ValidatorGrantTx {
            node_id,
            key_hash,
            sequence,
            timestamp: chrono::Utc::now().timestamp_millis(),
            signature: vec![],
        };
        grant.signature = signer
            .sign(&grant.signable_bytes(&self.blocks[0].hash()))?
            .to_bytes();
        self.add_transaction(Transaction::GrantValidator(grant))?;
        Ok(sequence)
    }

    pub fn last_policy_sequence(&self) -> u64 {
        self.pending_txs
            .iter()
            .rev()
            .find_map(|tx| match tx {
                Transaction::PolicyUpdate(update) => Some(update.sequence),
                _ => None,
            })
            .unwrap_or(self.state.policy_sequence)
    }

    pub fn add_transaction(&mut self, tx: Transaction) -> BlockchainResult<()> {
        self.state.validate_tx(&tx)?;
        if matches!(&tx, Transaction::PolicyUpdate(u) if u.sequence <= self.last_policy_sequence())
        {
            return Err(BlockchainError::InvalidTransaction(
                "Stale pending policy".into(),
            ));
        }
        if let Transaction::GrantValidator(grant) = &tx {
            if grant.sequence <= self.last_grant_sequence()
                || self.consensus.validators().contains(&grant.node_id)
                || self.pending_txs.iter().any(
                    |t| matches!(t, Transaction::GrantValidator(g) if g.node_id == grant.node_id),
                )
            {
                return Err(BlockchainError::InvalidTransaction(
                    "Duplicate or stale validator grant".into(),
                ));
            }
        }
        if let Transaction::RegisterNode(reg) = &tx {
            if let Some(previous) = self.pending_registration(reg.node_id) {
                reg.check_sequence(previous.sequence)?;
                if previous.verifying_key != reg.verifying_key {
                    return Err(BlockchainError::InvalidTransaction(format!(
                        "Conflicting pending identity for node {}",
                        reg.node_id
                    )));
                }
            }
        }
        self.pending_txs.push(tx);
        Ok(())
    }

    pub fn produce_block(
        &mut self,
        signing_key: &HybridSigningKey,
        validator_id: NodeId,
    ) -> BlockchainResult<Block> {
        let block = Block::new(
            self.height(),
            self.tip_hash(),
            self.pending_txs.clone(),
            chrono::Utc::now().timestamp_millis(),
            validator_id,
            &signing_key.verifying_key(),
        );
        self.append_verified(std::iter::once(block), Some(signing_key))?;
        Ok(self.blocks.last().expect("just appended one block").clone())
    }

    pub fn receive_block(&mut self, block: Block) -> BlockchainResult<()> {
        self.append_verified(std::iter::once(block), None)
    }

    /// Extend only the chain we already trust. This PoA prototype has no fork-choice proof.
    pub fn sync_chain(&mut self, blocks: Vec<Block>) -> BlockchainResult<()> {
        if !blocks.starts_with(&self.blocks) {
            return Err(BlockchainError::InvalidBlock(
                "Sync conflicts with local history".into(),
            ));
        }
        self.append_verified(blocks.into_iter().skip(self.blocks.len()), None)
    }

    fn append_verified(
        &mut self,
        blocks: impl ExactSizeIterator<Item = Block>,
        local_signer: Option<&HybridSigningKey>,
    ) -> BlockchainResult<()> {
        if blocks.len() == 0 {
            return Ok(());
        }
        // Stage only the live state. A bad last transaction must leave the tip,
        // validator rotation and pending registrations exactly as we found them.
        let mut state = self.state.clone();
        let mut consensus = self.consensus.clone();
        let mut prev_hash = self.tip_hash();
        let mut accepted = Vec::with_capacity(blocks.len());
        for mut block in blocks {
            let number = self.height() + accepted.len() as u64;
            let header = &block.header;
            if header.block_number != number {
                return Err(BlockchainError::InvalidBlock(format!(
                    "Expected block #{number}, got #{}",
                    header.block_number
                )));
            }

            // Only the parent state can authorize this block's signer.
            let genesis = &self.blocks[0].header;
            let expected = consensus
                .validator_for_block(number)
                .ok_or(BlockchainError::NoValidators)?;
            if header.validator_id != expected {
                return Err(BlockchainError::WrongValidator {
                    expected,
                    actual: header.validator_id,
                });
            }
            let authorized = if expected == genesis.validator_id {
                header.validator_vk == genesis.validator_vk
            } else {
                let key = state
                    .get_verifying_key(expected)
                    .ok_or(BlockchainError::UnknownNode(expected))?;
                header.validator_vk == key.to_bytes()
            };
            if !authorized {
                return Err(BlockchainError::InvalidBlock(format!(
                    "Signing key mismatch for validator {expected}"
                )));
            }
            if local_signer.is_none() {
                block.validate(&prev_hash)?;
            }
            for tx in &block.transactions {
                state.apply_tx(tx, number)?;
                if let Transaction::GrantValidator(grant) = tx {
                    if consensus.validators().contains(&grant.node_id) {
                        return Err(BlockchainError::InvalidTransaction(
                            "Already a validator".into(),
                        ));
                    }
                    consensus.add_validator(grant.node_id);
                }
            }
            // Don't burn a signing height on an invalid local candidate.
            if let Some(key) = local_signer {
                if let Some(store) = &mut self.store {
                    store.reserve(&block)?;
                }
                block.sign(key)?;
                block.validate(&prev_hash)?;
            }
            prev_hash = block.hash();
            state.height = number + 1;
            accepted.push(block);
        }

        if let Some(store) = &mut self.store {
            store.append(&accepted)?;
        }
        // A peer may have committed our queued rotation, or a newer one.
        if !self.pending_txs.is_empty() {
            let included: HashSet<_> = accepted
                .iter()
                .flat_map(|b| &b.transactions)
                .map(Transaction::tx_hash)
                .collect();
            self.pending_txs
                .retain(|tx| !included.contains(&tx.tx_hash()) && state.validate_tx(tx).is_ok());
        }
        self.state = state;
        self.consensus = consensus;
        self.blocks.extend(accepted);
        Ok(())
    }

    /// Get the hash of the latest block (chain tip).
    pub fn tip_hash(&self) -> BlockHash {
        self.blocks.last().map(|b| b.hash()).unwrap_or([0u8; 32])
    }

    /// Get the current chain height (number of blocks).
    pub fn height(&self) -> u64 {
        self.blocks.len() as u64
    }

    /// Check if it's a given validator's turn to produce the next block.
    pub fn is_my_turn(&self, node_id: NodeId) -> bool {
        self.consensus.is_valid_proposer(self.height(), node_id)
    }

    /// Get a Merkle proof for a transaction in a specific block.
    pub fn merkle_proof(&self, block_number: u64, tx_index: usize) -> Option<MerkleProof> {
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
    use crate::blockchain::transaction::{AnchorCircuitTx, RegisterNodeTx, SendMessageTx};
    use crate::onion::node::NodeCryptoTypeTag;
    use sha2::{Digest, Sha256};

    fn make_register_tx(sk: &HybridSigningKey, node_id: NodeId) -> Transaction {
        let vk = sk.verifying_key();
        let mut reg = RegisterNodeTx {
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
        assert_eq!(chain.consensus.validators(), &[0]);
        for id in 1..3 {
            chain
                .grant_validator(&sk, id, sk.verifying_key().fingerprint())
                .unwrap();
        }
        let block2 = chain.produce_block(&sk, 0).unwrap();
        assert_eq!(chain.consensus.validator_count(), 3);
        assert_eq!(block2.header.block_number, 2);
    }

    #[test]
    fn test_wrong_validator_rejected() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut chain = Blockchain::new(&sk, 0).unwrap();

        // Register two relays. Only genesis may propose.
        chain.add_transaction(make_register_tx(&sk, 0)).unwrap();
        chain.add_transaction(make_register_tx(&sk, 1)).unwrap();
        chain.produce_block(&sk, 0).unwrap();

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
                chain.blocks[i].header.prev_hash,
                prev_hash,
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
        chain.produce_block(&sk, 0).unwrap();

        // Send a message (circuit now exists in state)
        chain
            .add_transaction(Transaction::SendMessage(SendMessageTx {
                message_hash: Sha256::digest(b"Hello").into(),
                circuit_id: [42u8; 32],
                sender_node_id: 0,
                timestamp: 3000,
            }))
            .unwrap();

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
        for id in 1..7 {
            chain
                .grant_validator(&sk, id, sk.verifying_key().fingerprint())
                .unwrap();
        }
        chain.produce_block(&sk, 0).unwrap();
        assert_eq!(chain.consensus.validator_count(), 7);

        // Produce 7 blocks (full rotation)
        for block_num in 3..10u64 {
            let validator = chain
                .consensus
                .validator_for_block(block_num)
                .expect("Should have a validator");
            chain.produce_block(&sk, validator).unwrap();
        }

        assert_eq!(chain.height(), 10);

        // Verify all blocks
        for i in 1..chain.blocks.len() {
            let prev_hash = chain.blocks[i - 1].hash();
            chain.blocks[i].validate(&prev_hash).unwrap();
        }
    }
}
