//! Proof of Authority (PoA) consensus for the quantum-resilient blockchain.
//!
//! PoA uses a round-robin validator rotation: known validators take turns
//! producing blocks. The validator signs each block with their hybrid
//! signature (ML-DSA-65 + ECDSA), and that signature IS the consensus proof.
//!
//! This is chosen over PoW/PoS because:
//! - The thesis contribution is PQC integration, not consensus innovation
//! - PoA is deterministic, fast, and simple to implement
//! - The hybrid signature in each block IS the quantum-resistant consensus proof
//! - No mining waste (and SHA-256 mining is itself vulnerable to Grover's algorithm)

use crate::onion::node::NodeId;

/// Proof of Authority consensus with round-robin validator rotation.
#[derive(Clone, Debug)]
pub struct PoAConsensus {
    /// Ordered list of validator node IDs.
    validators: Vec<NodeId>,
}

impl PoAConsensus {
    /// Create a new empty consensus instance.
    pub fn new() -> Self {
        Self {
            validators: Vec::new(),
        }
    }

    /// Add a validator to the rotation.
    ///
    /// Called when a `RegisterNode` transaction is processed.
    /// Each registered node becomes a validator in PoA.
    pub fn add_validator(&mut self, node_id: NodeId) {
        if !self.validators.contains(&node_id) {
            self.validators.push(node_id);
            log::info!(
                "Validator {} added to PoA rotation (total: {})",
                node_id,
                self.validators.len()
            );
        }
    }

    /// Determine which validator should produce block N.
    ///
    /// Uses simple round-robin: `validators[block_number % validator_count]`.
    pub fn validator_for_block(&self, block_number: u64) -> Option<NodeId> {
        if self.validators.is_empty() {
            return None;
        }
        Some(self.validators[(block_number as usize) % self.validators.len()])
    }

    /// Check if a given node is the valid proposer for a block number.
    pub fn is_valid_proposer(&self, block_number: u64, node_id: NodeId) -> bool {
        self.validator_for_block(block_number) == Some(node_id)
    }

    /// Get the number of validators.
    pub fn validator_count(&self) -> usize {
        self.validators.len()
    }

    /// Get the list of all validators.
    pub fn validators(&self) -> &[NodeId] {
        &self.validators
    }
}

impl Default for PoAConsensus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_consensus() {
        let consensus = PoAConsensus::new();
        assert_eq!(consensus.validator_count(), 0);
        assert_eq!(consensus.validator_for_block(0), None);
        assert!(!consensus.is_valid_proposer(0, 42));
    }

    #[test]
    fn test_single_validator() {
        let mut consensus = PoAConsensus::new();
        consensus.add_validator(0);

        assert_eq!(consensus.validator_count(), 1);
        assert_eq!(consensus.validator_for_block(0), Some(0));
        assert_eq!(consensus.validator_for_block(1), Some(0));
        assert_eq!(consensus.validator_for_block(100), Some(0));
    }

    #[test]
    fn test_round_robin_3_validators() {
        let mut consensus = PoAConsensus::new();
        consensus.add_validator(10);
        consensus.add_validator(20);
        consensus.add_validator(30);

        assert_eq!(consensus.validator_for_block(0), Some(10));
        assert_eq!(consensus.validator_for_block(1), Some(20));
        assert_eq!(consensus.validator_for_block(2), Some(30));
        assert_eq!(consensus.validator_for_block(3), Some(10)); // wraps
        assert_eq!(consensus.validator_for_block(4), Some(20));
        assert_eq!(consensus.validator_for_block(5), Some(30));
    }

    #[test]
    fn test_is_valid_proposer() {
        let mut consensus = PoAConsensus::new();
        consensus.add_validator(0);
        consensus.add_validator(1);
        consensus.add_validator(2);

        assert!(consensus.is_valid_proposer(0, 0));
        assert!(!consensus.is_valid_proposer(0, 1));
        assert!(consensus.is_valid_proposer(1, 1));
        assert!(consensus.is_valid_proposer(2, 2));
    }

    #[test]
    fn test_no_duplicate_validators() {
        let mut consensus = PoAConsensus::new();
        consensus.add_validator(0);
        consensus.add_validator(0); // duplicate
        consensus.add_validator(1);

        assert_eq!(consensus.validator_count(), 2);
    }

    #[test]
    fn test_7_validator_rotation() {
        let mut consensus = PoAConsensus::new();
        for i in 0..7 {
            consensus.add_validator(i);
        }

        // Verify full rotation
        for block in 0..21u64 {
            let expected = (block % 7) as NodeId;
            assert_eq!(
                consensus.validator_for_block(block),
                Some(expected),
                "Block {block} should be validated by node {expected}"
            );
        }
    }
}
