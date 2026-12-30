//! SHA-256 Merkle tree for transaction integrity verification.
//!
//! Each block contains a Merkle tree of its transaction hashes. This provides:
//! - O(log n) inclusion proofs for any transaction
//! - Tamper detection: changing any transaction invalidates the root
//! - Compact representation: one 32-byte root summarizes all transactions
//!
//! ## Construction
//!
//! ```text
//!         root = H(H01 || H23)
//!        /                    \
//!   H01 = H(H0 || H1)    H23 = H(H2 || H3)
//!      /       \             /       \
//!    H0=tx0   H1=tx1     H2=tx2   H3=tx3*   (* = duplicated if odd)
//! ```

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// SHA-256 Merkle tree built from transaction hashes.
pub struct MerkleTree {
    /// All layers of the tree, from leaves (index 0) to root (last).
    layers: Vec<Vec<[u8; 32]>>,
}

/// Proof of inclusion for a leaf in the Merkle tree.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Index of the leaf in the original leaf array.
    pub leaf_index: usize,
    /// Sibling hashes along the path from leaf to root.
    pub siblings: Vec<ProofStep>,
}

/// A single step in a Merkle proof path.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofStep {
    /// The sibling hash at this level.
    pub hash: [u8; 32],
    /// Which side the sibling is on.
    pub side: Side,
}

/// Which side of the pair a sibling hash is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    Left,
    Right,
}

/// Compute SHA-256 of two concatenated hashes.
fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

impl MerkleTree {
    /// Build a Merkle tree from transaction hashes.
    ///
    /// If the number of leaves is odd, the last leaf is duplicated.
    /// An empty input produces a tree with a zero root.
    pub fn from_tx_hashes(hashes: &[[u8; 32]]) -> Self {
        if hashes.is_empty() {
            return Self {
                layers: vec![vec![]],
            };
        }

        let mut layers = Vec::new();
        let mut current_layer: Vec<[u8; 32]> = hashes.to_vec();

        // If odd number of leaves, duplicate the last one
        if current_layer.len() > 1 && !current_layer.len().is_multiple_of(2) {
            current_layer.push(*current_layer.last().unwrap());
        }

        layers.push(current_layer.clone());

        // Build tree bottom-up
        while current_layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));

            for pair in current_layer.chunks(2) {
                if pair.len() == 2 {
                    next_layer.push(hash_pair(&pair[0], &pair[1]));
                } else {
                    // Odd node at this level: duplicate
                    next_layer.push(hash_pair(&pair[0], &pair[0]));
                }
            }

            // If odd number at this level, duplicate last
            if next_layer.len() > 1 && next_layer.len() % 2 != 0 {
                next_layer.push(*next_layer.last().unwrap());
            }

            layers.push(next_layer.clone());
            current_layer = next_layer;
        }

        Self { layers }
    }

    /// Get the Merkle root hash.
    ///
    /// Returns `[0u8; 32]` for an empty tree.
    pub fn root(&self) -> [u8; 32] {
        if let Some(top) = self.layers.last() {
            if let Some(root) = top.first() {
                return *root;
            }
        }
        [0u8; 32]
    }

    /// Get the number of leaves (transactions) in the tree.
    pub fn leaf_count(&self) -> usize {
        if self.layers.is_empty() {
            0
        } else {
            // Count original leaves (before duplication)
            // We track duplicated leaves, but the original count matters
            self.layers[0].len()
        }
    }

    /// Generate a Merkle proof for a leaf at the given index.
    ///
    /// Returns `None` if the index is out of bounds.
    pub fn proof(&self, leaf_index: usize) -> Option<MerkleProof> {
        if self.layers.is_empty() || leaf_index >= self.layers[0].len() {
            return None;
        }

        let mut siblings = Vec::new();
        let mut idx = leaf_index;

        for layer in &self.layers[..self.layers.len().saturating_sub(1)] {
            let sibling_idx = if idx.is_multiple_of(2) {
                idx + 1
            } else {
                idx - 1
            };

            if sibling_idx < layer.len() {
                siblings.push(ProofStep {
                    hash: layer[sibling_idx],
                    side: if idx.is_multiple_of(2) {
                        Side::Right
                    } else {
                        Side::Left
                    },
                });
            }

            idx /= 2;
        }

        Some(MerkleProof {
            leaf_index,
            siblings,
        })
    }
}

impl MerkleProof {
    /// Verify that a leaf hash is included in a Merkle tree with the expected root.
    pub fn verify(&self, leaf_hash: [u8; 32], expected_root: [u8; 32]) -> bool {
        let mut current = leaf_hash;

        for step in &self.siblings {
            current = match step.side {
                Side::Left => hash_pair(&step.hash, &current),
                Side::Right => hash_pair(&current, &step.hash),
            };
        }

        current == expected_root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Sha256;

    fn make_hash(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    #[test]
    fn test_empty_tree() {
        let tree = MerkleTree::from_tx_hashes(&[]);
        assert_eq!(tree.root(), [0u8; 32]);
        assert!(tree.proof(0).is_none());
    }

    #[test]
    fn test_single_leaf() {
        let leaf = make_hash(b"tx0");
        let tree = MerkleTree::from_tx_hashes(&[leaf]);
        // Single leaf: root IS the leaf
        assert_eq!(tree.root(), leaf);
    }

    #[test]
    fn test_two_leaves() {
        let h0 = make_hash(b"tx0");
        let h1 = make_hash(b"tx1");
        let tree = MerkleTree::from_tx_hashes(&[h0, h1]);

        let expected_root = hash_pair(&h0, &h1);
        assert_eq!(tree.root(), expected_root);
    }

    #[test]
    fn test_four_leaves() {
        let hashes: Vec<[u8; 32]> = (0..4)
            .map(|i| make_hash(format!("tx{i}").as_bytes()))
            .collect();
        let tree = MerkleTree::from_tx_hashes(&hashes);

        let h01 = hash_pair(&hashes[0], &hashes[1]);
        let h23 = hash_pair(&hashes[2], &hashes[3]);
        let expected_root = hash_pair(&h01, &h23);
        assert_eq!(tree.root(), expected_root);
    }

    #[test]
    fn test_odd_leaves_duplicated() {
        let hashes: Vec<[u8; 32]> = (0..3)
            .map(|i| make_hash(format!("tx{i}").as_bytes()))
            .collect();
        let tree = MerkleTree::from_tx_hashes(&hashes);
        // 3 leaves → duplicate last: [tx0, tx1, tx2, tx2]
        assert_ne!(tree.root(), [0u8; 32]);
    }

    #[test]
    fn test_proof_verification_2_leaves() {
        let h0 = make_hash(b"tx0");
        let h1 = make_hash(b"tx1");
        let tree = MerkleTree::from_tx_hashes(&[h0, h1]);
        let root = tree.root();

        let proof0 = tree.proof(0).expect("Proof for leaf 0 should exist");
        assert!(proof0.verify(h0, root), "Proof for leaf 0 should verify");

        let proof1 = tree.proof(1).expect("Proof for leaf 1 should exist");
        assert!(proof1.verify(h1, root), "Proof for leaf 1 should verify");
    }

    #[test]
    fn test_proof_verification_7_leaves() {
        let hashes: Vec<[u8; 32]> = (0..7)
            .map(|i| make_hash(format!("tx{i}").as_bytes()))
            .collect();
        let tree = MerkleTree::from_tx_hashes(&hashes);
        let root = tree.root();

        // Verify proof for every leaf
        for (i, hash) in hashes.iter().enumerate() {
            let proof = tree
                .proof(i)
                .unwrap_or_else(|| panic!("Proof for leaf {i} should exist"));
            assert!(
                proof.verify(*hash, root),
                "Proof for leaf {i} should verify"
            );
        }
    }

    #[test]
    fn test_proof_rejects_wrong_leaf() {
        let h0 = make_hash(b"tx0");
        let h1 = make_hash(b"tx1");
        let tree = MerkleTree::from_tx_hashes(&[h0, h1]);
        let root = tree.root();

        let proof0 = tree.proof(0).unwrap();
        let wrong_leaf = make_hash(b"wrong");
        assert!(
            !proof0.verify(wrong_leaf, root),
            "Wrong leaf must not verify"
        );
    }

    #[test]
    fn test_proof_rejects_wrong_root() {
        let h0 = make_hash(b"tx0");
        let h1 = make_hash(b"tx1");
        let tree = MerkleTree::from_tx_hashes(&[h0, h1]);

        let proof0 = tree.proof(0).unwrap();
        let wrong_root = make_hash(b"wrong_root");
        assert!(!proof0.verify(h0, wrong_root), "Wrong root must not verify");
    }

    #[test]
    fn test_deterministic_root() {
        let hashes: Vec<[u8; 32]> = (0..5)
            .map(|i| make_hash(format!("tx{i}").as_bytes()))
            .collect();
        let tree1 = MerkleTree::from_tx_hashes(&hashes);
        let tree2 = MerkleTree::from_tx_hashes(&hashes);
        assert_eq!(
            tree1.root(),
            tree2.root(),
            "Same leaves must produce same root"
        );
    }
}
