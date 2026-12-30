//! # Blockchain Module
//!
//! Purpose-built blockchain with native hybrid PQC signature verification.
//!
//! - [`transaction`] — Transaction types (RegisterNode, GrantValidator, PolicyUpdate, AnchorCircuit, SendMessage)
//! - [`merkle`] — SHA-256 binary Merkle tree with proof generation/verification
//! - [`block`] — Block structure with hybrid PQC-signed headers
//! - [`state`] — In-memory chain state and node registry
//! - [`consensus`] — Proof of Authority round-robin consensus
//! - [`chain`] — Top-level blockchain coordinator

pub mod block;
pub mod chain;
pub mod consensus;
pub mod merkle;
pub mod state;
pub mod transaction;

pub use block::{Block, BlockHeader};
pub use chain::Blockchain;
pub use consensus::PoAConsensus;
pub use merkle::{MerkleProof, MerkleTree};
pub use state::{ChainState, ThreatLevel};
pub use transaction::{
    AnchorCircuitTx, PolicyUpdate, RegisterNodeTx, SendMessageTx, Transaction, ValidatorGrantTx,
};
