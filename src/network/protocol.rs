//! Wire protocol for inter-node communication.
//!
//! All messages are length-prefixed JSON over TCP:
//! ```text
//! [4-byte big-endian length][JSON payload]
//! ```
//!
//! Message types cover the full blockchain + onion routing lifecycle:
//! - Node discovery and handshaking
//! - Transaction and block propagation
//! - Chain synchronization
//! - Onion message forwarding

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::blockchain::block::Block;
use crate::blockchain::state::RegisteredNodeInfo;
use crate::blockchain::transaction::Transaction;
use crate::error::NetworkError;
use crate::onion::node::NodeId;

/// Maximum message size: 16 MiB (blocks can be large with many transactions).
const MAX_MESSAGE_SIZE: u32 = 16 * 1024 * 1024;

/// Network message types exchanged between nodes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NetMessage {
    /// Initial handshake: announce node identity and listen address.
    Hello {
        node_id: NodeId,
        listen_addr: String,
    },

    /// Broadcast a new transaction to peers.
    NewTransaction(Transaction),

    /// Broadcast a newly produced block.
    NewBlock(Block),

    /// Request full chain synchronization from a peer.
    RequestChainSync,

    /// Response to a chain sync request: all blocks from genesis.
    ChainSyncResponse { blocks: Vec<Block> },

    /// Forward an onion-encrypted payload to the next hop.
    OnionForward {
        /// The encrypted onion data to forward.
        data: Vec<u8>,
        /// Address of the next hop (or empty if this is the exit node).
        next_hop: String,
    },

    /// Confirmation that a message reached the exit node and was decrypted.
    OnionDelivered {
        /// SHA-256 hash of the delivered plaintext.
        message_hash: [u8; 32],
    },

    /// Query the list of registered nodes (used by messaging clients).
    QueryNodes,

    /// Response to QueryNodes: list of all registered nodes.
    NodesResponse {
        nodes: Vec<RegisteredNodeInfo>,
    },

    /// Change the network threat level dynamically (Admin command).
    SetThreatLevel(crate::blockchain::state::ThreatLevel),

    /// Dashboard query to get full macro state of the node.
    QueryState,

    /// Response to QueryState.
    StateResponse {
        height: u64,
        threat_level: crate::blockchain::state::ThreatLevel,
        classical_nodes: usize,
        pqc_nodes: usize,
        hybrid_nodes: usize,
        total_circuits: usize,
        total_messages: usize,
        validator_count: usize,
    },

    /// Request a Merkle proof for a specific transaction by its hash.
    RequestMerkleProof {
        tx_hash: [u8; 32],
    },

    /// Response with the Merkle proof (if found), and the block root.
    MerkleProofResponse {
        proof: Option<crate::blockchain::merkle::MerkleProof>,
        root: [u8; 32],
        block_number: u64,
        timestamp: i64,
    },
}

/// Write a length-prefixed JSON message to a TCP stream.
///
/// Wire format: `[4-byte big-endian length][JSON bytes]`
pub async fn write_message(
    stream: &mut TcpStream,
    msg: &NetMessage,
) -> Result<(), NetworkError> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| NetworkError::SerializationError(e.to_string()))?;

    let len = payload.len() as u32;
    if len > MAX_MESSAGE_SIZE {
        return Err(NetworkError::ProtocolError(format!(
            "Message too large: {} bytes (max {})",
            len, MAX_MESSAGE_SIZE
        )));
    }

    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(NetworkError::Io)?;
    stream
        .write_all(&payload)
        .await
        .map_err(NetworkError::Io)?;
    stream.flush().await.map_err(NetworkError::Io)?;

    Ok(())
}

/// Read a length-prefixed JSON message from a TCP stream.
///
/// Returns `None` if the connection was closed cleanly (0 bytes read).
pub async fn read_message(
    stream: &mut TcpStream,
) -> Result<Option<NetMessage>, NetworkError> {
    // Read the 4-byte length prefix
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(NetworkError::Io(e)),
    }

    let len = u32::from_be_bytes(len_buf);
    if len > MAX_MESSAGE_SIZE {
        return Err(NetworkError::ProtocolError(format!(
            "Message too large: {} bytes (max {})",
            len, MAX_MESSAGE_SIZE
        )));
    }

    // Read the JSON payload
    let mut payload = vec![0u8; len as usize];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(NetworkError::Io)?;

    let msg: NetMessage = serde_json::from_slice(&payload)
        .map_err(|e| NetworkError::SerializationError(e.to_string()))?;

    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_hello_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_message(&mut stream).await.unwrap().unwrap()
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let msg = NetMessage::Hello {
            node_id: 42,
            listen_addr: "127.0.0.1:8042".into(),
        };
        write_message(&mut client, &msg).await.unwrap();
        drop(client);

        let received = server.await.unwrap();
        match received {
            NetMessage::Hello { node_id, listen_addr } => {
                assert_eq!(node_id, 42);
                assert_eq!(listen_addr, "127.0.0.1:8042");
            }
            other => panic!("Expected Hello, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_transaction_roundtrip() {
        use crate::blockchain::transaction::SendMessageTx;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let tx = Transaction::SendMessage(SendMessageTx {
            message_hash: [0xAB; 32],
            circuit_id: [0xCD; 32],
            sender_node_id: 7,
            timestamp: 12345,
        });

        let tx_clone = tx.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_message(&mut stream).await.unwrap().unwrap()
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        write_message(&mut client, &NetMessage::NewTransaction(tx_clone))
            .await
            .unwrap();
        drop(client);

        let received = server.await.unwrap();
        match received {
            NetMessage::NewTransaction(received_tx) => {
                assert_eq!(received_tx.tx_hash(), tx.tx_hash());
            }
            other => panic!("Expected NewTransaction, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_connection_closed_returns_none() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_message(&mut stream).await.unwrap()
        });

        let client = TcpStream::connect(addr).await.unwrap();
        drop(client); // close immediately

        let result = server.await.unwrap();
        assert!(result.is_none(), "Closed connection should return None");
    }

    #[tokio::test]
    async fn test_multiple_messages() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut msgs = Vec::new();
            while let Some(msg) = read_message(&mut stream).await.unwrap() {
                msgs.push(msg);
            }
            msgs
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        for i in 0..5 {
            let msg = NetMessage::Hello {
                node_id: i,
                listen_addr: format!("127.0.0.1:{}", 8000 + i),
            };
            write_message(&mut client, &msg).await.unwrap();
        }
        drop(client);

        let msgs = server.await.unwrap();
        assert_eq!(msgs.len(), 5);
    }
}
