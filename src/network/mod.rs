//! # Network Module
//!
//! Localhost multi-process networking for the blockchain.
//!
//! - [`protocol`] — Length-prefixed JSON wire protocol over TCP
//! - [`peer`] — Peer connection management
//! - [`node_process`] — Main event loop for a blockchain node process

#[cfg(unix)]
pub mod admin;
pub mod auth;
pub mod node_process;
pub mod peer;
pub mod protocol;

pub use node_process::{run_node, NodeConfig};
pub use peer::PeerManager;
pub use protocol::NetMessage;
