//! Cryptographic primitives for the hybrid onion protocol.
//!
//! This module provides three layers of abstraction:
//!
//! 1. **PQC** ([`pqc`]) — ML-KEM-768 key encapsulation mechanism via liboqs
//! 2. **Classical** ([`classical`]) — X25519 Diffie-Hellman + AES-256-GCM
//! 3. **Hybrid** ([`hybrid`]) — Combined PQC + classical encryption for onion layers

pub mod classical;
pub mod hybrid;
pub mod hybrid_sig;
pub mod pqc;
pub mod signatures;

/// Size of AES-256-GCM key in bytes
pub const AES_KEY_SIZE: usize = 32;

/// Size of AES-256-GCM nonce in bytes
pub const AES_NONCE_SIZE: usize = 12;

/// Size of AES-256-GCM authentication tag in bytes
pub const AES_TAG_SIZE: usize = 16;
