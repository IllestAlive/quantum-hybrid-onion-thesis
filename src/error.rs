//! Unified error types for the quantum hybrid onion protocol.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("ML-KEM key generation failed: {0}")]
    PqcKeyGenFailed(String),

    #[error("ML-KEM encapsulation failed: {0}")]
    PqcEncapsFailed(String),

    #[error("ML-KEM decapsulation failed: {0}")]
    PqcDecapsFailed(String),

    #[error("X25519 key exchange failed: {0}")]
    ClassicalKeyExchangeFailed(String),

    #[error("AES-256-GCM encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("AES-256-GCM decryption failed: {0}")]
    DecryptionFailed(String),

    #[error("HKDF key derivation failed: {0}")]
    KeyDerivationFailed(String),

    #[error("Invalid key material: {0}")]
    InvalidKeyMaterial(String),

    #[error("ML-DSA key generation failed: {0}")]
    PqcSigKeyGenFailed(String),

    #[error("ML-DSA signing failed: {0}")]
    PqcSignFailed(String),

    #[error("ML-DSA verification failed: {0}")]
    PqcVerifyFailed(String),

    #[error("ECDSA signing failed: {0}")]
    EcdsaSignFailed(String),

    #[error("ECDSA verification failed: {0}")]
    EcdsaVerifyFailed(String),

    #[error("Hybrid signature verification failed: {0}")]
    HybridSigVerifyFailed(String),
}

#[derive(Debug, Error)]
pub enum OnionError {
    #[error("Cryptographic operation failed: {0}")]
    Crypto(#[from] CryptoError),

    #[error("Circuit construction failed: {0}")]
    CircuitBuildFailed(String),

    #[error("Onion layer unwrap failed at node {node_index}: {reason}")]
    UnwrapFailed { node_index: usize, reason: String },

    #[error("Invalid circuit: {0}")]
    InvalidCircuit(String),

    #[error("Message too large: {size} bytes (max {max_size})")]
    MessageTooLarge { size: usize, max_size: usize },
}

#[derive(Debug, Error)]
pub enum BlockchainError {
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Cryptographic operation failed: {0}")]
    Crypto(#[from] CryptoError),

    #[error("Invalid block: {0}")]
    InvalidBlock(String),

    #[error("Invalid transaction: {0}")]
    InvalidTransaction(String),

    #[error("Stale registration for node {node_id}: sequence {received} must exceed {last}")]
    StaleRegistration {
        node_id: u64,
        last: u64,
        received: u64,
    },

    #[error("Duplicate node registration: node {0}")]
    DuplicateNode(u64),

    #[error("Unknown node: {0}")]
    UnknownNode(u64),

    #[error("Not this validator's turn: expected node {expected}, got node {actual}")]
    WrongValidator { expected: u64, actual: u64 },

    #[error("Chain state error: {0}")]
    StateError(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("No validators registered")]
    NoValidators,
}

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("Rejected chain sync: {0}")]
    HistoryConflict(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0} timed out")]
    Timeout(&'static str),

    #[error("Network capacity exhausted: {0}")]
    Capacity(&'static str),

    #[error("Connection failed: {0}")]
    ConnectionFailed(String),

    #[error("Protocol error: {0}")]
    ProtocolError(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Peer not found: node {0}")]
    PeerNotFound(u64),
}

pub type CryptoResult<T> = Result<T, CryptoError>;
pub type OnionResult<T> = Result<T, OnionError>;
pub type BlockchainResult<T> = Result<T, BlockchainError>;
pub type NetworkResult<T> = Result<T, NetworkError>;
