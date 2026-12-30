//! Peer connection management for the blockchain network.
//!
//! Each node maintains a set of peer connections via TCP. The `PeerManager`
//! handles connecting to peers, broadcasting messages, and sending targeted
//! messages to specific nodes.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::RwLock;

use crate::error::NetworkError;
use crate::network::protocol::{write_message, NetMessage};
use crate::onion::node::NodeId;

/// Information about a connected peer.
#[derive(Debug)]
pub struct PeerInfo {
    pub node_id: NodeId,
    pub listen_addr: String,
}

/// Manages connections to peer nodes in the network.
///
/// Thread-safe via `Arc<RwLock<...>>` for use across tokio tasks.
pub struct PeerManager {
    /// This node's ID.
    pub node_id: NodeId,
    /// This node's listen address.
    pub listen_addr: String,
    /// Known peers: node_id -> (listen_addr).
    peers: Arc<RwLock<HashMap<NodeId, PeerInfo>>>,
}

impl PeerManager {
    /// Create a new peer manager.
    pub fn new(node_id: NodeId, listen_addr: String) -> Self {
        Self {
            node_id,
            listen_addr,
            peers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Register a peer that we've learned about (via Hello or config).
    /// Returns true if it was newly added, false if already known.
    pub async fn add_peer(&self, node_id: NodeId, listen_addr: String) -> bool {
        if node_id == self.node_id {
            return false; // don't add self
        }
        let mut peers = self.peers.write().await;
        if peers.contains_key(&node_id) {
            return false;
        }
        peers.insert(
            node_id,
            PeerInfo {
                node_id,
                listen_addr: listen_addr.clone(),
            },
        );
        log::info!(
            "Node {}: peer {} registered at {}",
            self.node_id,
            node_id,
            listen_addr
        );
        true
    }

    /// Send a message to a specific peer by node ID.
    ///
    /// Opens a fresh TCP connection for each send (stateless approach,
    /// simpler than maintaining persistent connections for a localhost demo).
    pub async fn send_to(&self, node_id: NodeId, msg: &NetMessage) -> Result<(), NetworkError> {
        let peers = self.peers.read().await;
        let peer = peers
            .get(&node_id)
            .ok_or(NetworkError::PeerNotFound(node_id))?;

        let mut stream = TcpStream::connect(&peer.listen_addr).await.map_err(|e| {
            NetworkError::ConnectionFailed(format!(
                "Failed to connect to node {} at {}: {}",
                node_id, peer.listen_addr, e
            ))
        })?;

        write_message(&mut stream, msg).await?;
        Ok(())
    }

    /// Broadcast a message to all known peers.
    ///
    /// Errors from individual peers are logged but don't stop the broadcast.
    pub async fn broadcast(&self, msg: &NetMessage) {
        let peers = self.peers.read().await;
        let addrs: Vec<(NodeId, String)> = peers
            .values()
            .map(|p| (p.node_id, p.listen_addr.clone()))
            .collect();
        drop(peers); // release lock before network I/O

        for (peer_id, addr) in addrs {
            match TcpStream::connect(&addr).await {
                Ok(mut stream) => {
                    if let Err(e) = write_message(&mut stream, msg).await {
                        log::warn!(
                            "Node {}: failed to send to peer {} at {}: {}",
                            self.node_id,
                            peer_id,
                            addr,
                            e
                        );
                    }
                }
                Err(e) => {
                    log::warn!(
                        "Node {}: failed to connect to peer {} at {}: {}",
                        self.node_id,
                        peer_id,
                        addr,
                        e
                    );
                }
            }
        }
    }

    /// Send a message to a peer by address (for initial handshake before we know their node_id).
    pub async fn send_to_addr(&self, addr: &str, msg: &NetMessage) -> Result<(), NetworkError> {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| {
            NetworkError::ConnectionFailed(format!("Failed to connect to {}: {}", addr, e))
        })?;
        write_message(&mut stream, msg).await?;
        Ok(())
    }

    /// Get the number of known peers.
    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    /// Get the listen address for a peer by node ID.
    pub async fn peer_addr(&self, node_id: NodeId) -> Option<String> {
        self.peers
            .read()
            .await
            .get(&node_id)
            .map(|p| p.listen_addr.clone())
    }

    /// Get all known peer IDs.
    pub async fn peer_ids(&self) -> Vec<NodeId> {
        self.peers.read().await.keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_add_peer() {
        let pm = PeerManager::new(0, "127.0.0.1:8000".into());
        pm.add_peer(1, "127.0.0.1:8001".into()).await;
        pm.add_peer(2, "127.0.0.1:8002".into()).await;

        assert_eq!(pm.peer_count().await, 2);
        assert_eq!(pm.peer_addr(1).await.unwrap(), "127.0.0.1:8001");
    }

    #[tokio::test]
    async fn test_no_self_peer() {
        let pm = PeerManager::new(0, "127.0.0.1:8000".into());
        pm.add_peer(0, "127.0.0.1:8000".into()).await; // self
        assert_eq!(pm.peer_count().await, 0);
    }

    #[tokio::test]
    async fn test_send_to_unknown_peer() {
        let pm = PeerManager::new(0, "127.0.0.1:8000".into());
        let msg = NetMessage::SeedQuery {
            nonce: [0; 32],
            query: crate::network::auth::Query::Nodes,
        };
        let result = pm.send_to(99, &msg).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_send_to_peer() {
        use crate::network::protocol::read_message;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_message(&mut stream).await.unwrap().unwrap()
        });

        let pm = PeerManager::new(0, "127.0.0.1:8000".into());
        pm.add_peer(1, addr).await;

        let msg = NetMessage::Hello {
            node_id: 0,
            listen_addr: "127.0.0.1:8000".into(),
        };
        pm.send_to(1, &msg).await.unwrap();

        let received = server.await.unwrap();
        match received {
            NetMessage::Hello { node_id, .. } => assert_eq!(node_id, 0),
            other => panic!("Expected Hello, got {:?}", other),
        }
    }
}
