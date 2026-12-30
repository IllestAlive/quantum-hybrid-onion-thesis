//! # Quantum Resilient Hybrid Onion-Layered Blockchain
//!
//! This library implements a hybrid onion routing protocol that combines
//! post-quantum cryptography (ML-KEM-768) with classical cryptography
//! (X25519 + AES-256-GCM) for quantum-resilient blockchain messaging.
//!
//! ## Architecture
//!
//! The protocol assigns node roles in the onion circuit:
//! - **Classical nodes** (default): X25519 key exchange + AES-256-GCM encryption
//! - **PQC nodes** (every Nth node): ML-KEM-768 key encapsulation + AES-256-GCM
//!
//! This selective PQC placement balances quantum resilience against
//! computational overhead, keeping gas costs practical for on-chain verification.
//!
//! ## Module Overview
//!
//! - [`crypto`] — Cryptographic primitives (PQC, classical, hybrid)
//! - [`onion`]  — Onion routing protocol (nodes, circuits, messages)
//! - [`error`]  — Unified error types

pub mod app;
pub mod blockchain;
pub mod crypto;
pub mod error;
pub mod network;
pub mod onion;
pub mod security;
mod storage;

/// Default PQC node interval: every 3rd node uses ML-KEM-768
pub const DEFAULT_PQC_INTERVAL: usize = 3;

/// Protocol version identifier for hybrid headers
pub const PROTOCOL_VERSION: u8 = 0x01;
