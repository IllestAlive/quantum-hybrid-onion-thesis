//! Onion routing protocol: nodes, circuits, and message wrapping.
//!
//! This module implements the multi-hop onion routing layer that
//! uses the hybrid crypto primitives to build quantum-resilient
//! communication channels over a blockchain network.

pub mod circuit;
pub mod message;
pub mod node;

/// Maximum number of nodes in a single onion circuit.
pub const MAX_CIRCUIT_LENGTH: usize = 15;

/// Maximum plaintext payload size (bytes).
pub const MAX_PAYLOAD_SIZE: usize = 65536; // 64 KB
