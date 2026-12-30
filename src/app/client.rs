//! Messaging client — builds an onion circuit from on-chain node registry
//! and sends an end-to-end encrypted message through it.
//!
//! Usage:
//! ```text
//! cargo run -- send --connect 127.0.0.1:9000 --message "Hello quantum world"
//! ```

use tokio::net::TcpStream;

use crate::blockchain::state::RegisteredNodeInfo;
use crate::crypto::classical::ClassicalPublicKey;
use crate::crypto::hybrid::{encrypt_classical, encrypt_hybrid, encrypt_pqc, EncryptedLayer};
use crate::crypto::pqc::PqcPublicKey;
use crate::network::node_process::encode_onion_layer;
use crate::network::protocol::{read_message, write_message, NetMessage};
use crate::onion::node::NodeCryptoTypeTag;

/// Errors returned by the messaging client.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("network error: {0}")]
    Network(#[from] crate::error::NetworkError),
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::error::CryptoError),
    #[error("no registered nodes available on the network")]
    NoNodes,
    #[error("unexpected response from bootstrap node")]
    UnexpectedResponse,
    #[error("invalid key material: {0}")]
    InvalidKey(String),
}

/// A client that can query the blockchain and route onion messages.
pub struct MessagingClient {
    bootstrap_addr: String,
}

impl MessagingClient {
    pub fn new(bootstrap_addr: impl Into<String>) -> Self {
        Self {
            bootstrap_addr: bootstrap_addr.into(),
        }
    }

    /// Fetch the list of registered nodes from the bootstrap node.
    pub async fn fetch_registered_nodes(&self) -> Result<Vec<RegisteredNodeInfo>, ClientError> {
        let mut stream = TcpStream::connect(&self.bootstrap_addr).await?;
        write_message(&mut stream, &NetMessage::QueryNodes).await?;

        match read_message(&mut stream).await? {
            Some(NetMessage::NodesResponse { nodes }) => Ok(nodes),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Build an ordered circuit from a set of registered nodes.
    ///
    /// Takes the first `max_nodes` from the list, sorted by node_id for
    /// determinism.
    pub fn build_circuit(
        &self,
        mut nodes: Vec<RegisteredNodeInfo>,
        max_nodes: usize,
    ) -> Result<Vec<RegisteredNodeInfo>, ClientError> {
        if nodes.is_empty() {
            return Err(ClientError::NoNodes);
        }
        nodes.sort_by_key(|n| n.node_id);
        nodes.truncate(max_nodes.max(1));
        Ok(nodes)
    }

    /// Wrap a plaintext message into a multi-layer onion for the given
    /// circuit. Each layer's decrypted content carries the address of
    /// the next hop (or empty string at the exit).
    pub fn wrap_onion(
        &self,
        plaintext: &[u8],
        circuit: &[RegisteredNodeInfo],
    ) -> Result<Vec<u8>, ClientError> {
        if circuit.is_empty() {
            return Err(ClientError::NoNodes);
        }

        // Start with the innermost (exit) layer: empty next_hop + plaintext.
        let mut current_plain = encode_onion_layer("", plaintext);

        // Walk from exit node inward to entry node.
        for i in (0..circuit.len()).rev() {
            let node = &circuit[i];
            let layer = encrypt_for_info(node, &current_plain)?;
            let layer_bytes = layer.to_bytes();

            if i == 0 {
                // This is the outermost layer — entry node ciphertext.
                return Ok(layer_bytes);
            }

            // Prepend the NEXT node's address so the preceding node
            // knows where to forward the ciphertext.
            let next_addr = circuit[i].listen_addr.as_str();
            current_plain = encode_onion_layer(next_addr, &layer_bytes);
        }
        // Single-node circuit falls through here.
        Ok(current_plain)
    }

    /// Send a message through a freshly built onion circuit of up to
    /// `max_nodes` nodes (default 7).
    pub async fn send_message(
        &self,
        text: &str,
        max_nodes: usize,
    ) -> Result<CircuitSendResult, ClientError> {
        let all_nodes = self.fetch_registered_nodes().await?;
        let node_count = all_nodes.len();
        let circuit = self.build_circuit(all_nodes, max_nodes)?;
        let entry_addr = circuit[0].listen_addr.clone();
        let circuit_ids: Vec<u64> = circuit.iter().map(|n| n.node_id).collect();
        let pqc_count = circuit
            .iter()
            .filter(|n| n.crypto_type != NodeCryptoTypeTag::Classical)
            .count();

        let onion_bytes = self.wrap_onion(text.as_bytes(), &circuit)?;
        let onion_len = onion_bytes.len();

        // Ship to entry node.
        let mut stream = TcpStream::connect(&entry_addr).await?;
        let msg = NetMessage::OnionForward {
            data: onion_bytes,
            next_hop: String::new(),
        };
        write_message(&mut stream, &msg).await?;

        Ok(CircuitSendResult {
            discovered_nodes: node_count,
            circuit_ids,
            entry_addr,
            pqc_nodes: pqc_count,
            onion_bytes: onion_len,
            plaintext_bytes: text.len(),
        })
    }

    /// Admin command: Change the global threat level to dynamically alter PQC density
    pub async fn set_threat_level(
        &self,
        level: crate::blockchain::state::ThreatLevel,
    ) -> Result<(), ClientError> {
        let mut stream = TcpStream::connect(&self.bootstrap_addr).await?;
        let msg = NetMessage::SetThreatLevel(level);
        write_message(&mut stream, &msg).await?;
        Ok(())
    }

    /// Fetch a Merkle proof for a transaction and verify it against the block root
    pub async fn verify_circuit(
        &self,
        tx_hash_hex: &str,
    ) -> Result<bool, ClientError> {
        let mut tx_hash = [0u8; 32];
        let bytes = hex::decode(tx_hash_hex).map_err(|_| ClientError::InvalidKey("Invalid hex string".into()))?;
        if bytes.len() != 32 {
            return Err(ClientError::InvalidKey("Hex string must be 32 bytes".into()));
        }
        tx_hash.copy_from_slice(&bytes);

        let mut stream = TcpStream::connect(&self.bootstrap_addr).await?;
        write_message(&mut stream, &NetMessage::RequestMerkleProof { tx_hash }).await?;

        match read_message(&mut stream).await? {
            Some(NetMessage::MerkleProofResponse { proof, root, block_number, timestamp: _ }) => {
                if let Some(p) = proof {
                    let valid = p.verify(tx_hash, root);
                    if valid {
                        println!("✓ Verified! Tx included in Block #{} (Root: {})",
                                 block_number, hex::encode(root));
                        Ok(true)
                    } else {
                        println!("✗ Invalid Proof received for Block #{}", block_number);
                        Ok(false)
                    }
                } else {
                    println!("Not found: The transaction hash was not found in the blockchain.");
                    Ok(false)
                }
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }
}

/// Summary of a successful message send.
#[derive(Debug)]
pub struct CircuitSendResult {
    pub discovered_nodes: usize,
    pub circuit_ids: Vec<u64>,
    pub entry_addr: String,
    pub pqc_nodes: usize,
    pub onion_bytes: usize,
    pub plaintext_bytes: usize,
}

/// Encrypt a layer plaintext for a specific registered node, picking the
/// right cipher suite based on the node's declared crypto type.
fn encrypt_for_info(
    node: &RegisteredNodeInfo,
    plaintext: &[u8],
) -> Result<EncryptedLayer, ClientError> {
    let classical_pk = ClassicalPublicKey {
        bytes: node
            .classical_pk
            .as_slice()
            .try_into()
            .map_err(|_| ClientError::InvalidKey("classical pk length".into()))?,
    };

    match node.crypto_type {
        NodeCryptoTypeTag::Classical => Ok(encrypt_classical(&classical_pk, plaintext)?),
        NodeCryptoTypeTag::Pqc => {
            let pqc_pk = PqcPublicKey {
                bytes: node
                    .pqc_pk
                    .as_ref()
                    .ok_or_else(|| ClientError::InvalidKey("PQC node missing PQC pk".into()))?
                    .clone(),
            };
            Ok(encrypt_pqc(&pqc_pk, plaintext)?)
        }
        NodeCryptoTypeTag::Hybrid => {
            let pqc_pk = PqcPublicKey {
                bytes: node
                    .pqc_pk
                    .as_ref()
                    .ok_or_else(|| ClientError::InvalidKey("Hybrid node missing PQC pk".into()))?
                    .clone(),
            };
            Ok(encrypt_hybrid(&classical_pk, &pqc_pk, plaintext)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_circuit_empty_nodes() {
        let client = MessagingClient::new("127.0.0.1:0");
        
        let result = client.build_circuit(vec![], 3);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ClientError::NoNodes));
    }

    #[test]
    fn test_build_circuit_truncates_nodes() {
        let client = MessagingClient::new("127.0.0.1:0");
        
        let nodes = vec![
            RegisteredNodeInfo {
                node_id: 0,
                crypto_type: NodeCryptoTypeTag::Classical,
                classical_pk: vec![0u8; 32],
                pqc_pk: None,
                listen_addr: "127.0.0.1:9000".into(),
            },
            RegisteredNodeInfo {
                node_id: 1,
                crypto_type: NodeCryptoTypeTag::Pqc,
                classical_pk: vec![0u8; 32],
                pqc_pk: Some(vec![0u8; 1568]),
                listen_addr: "127.0.0.1:9001".into(),
            },
            RegisteredNodeInfo {
                node_id: 2,
                crypto_type: NodeCryptoTypeTag::Hybrid,
                classical_pk: vec![0u8; 32],
                pqc_pk: Some(vec![0u8; 1568]),
                listen_addr: "127.0.0.1:9002".into(),
            },
        ];
        
        let circuit = client.build_circuit(nodes.clone(), 2).unwrap();
        assert_eq!(circuit.len(), 2);
        assert_eq!(circuit[0].node_id, 0);
        assert_eq!(circuit[1].node_id, 1);
    }

    #[test]
    fn test_wrap_onion_empty_circuit() {
        let client = MessagingClient::new("127.0.0.1:0");
        
        let result = client.wrap_onion(b"hello", &[]);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ClientError::NoNodes));
    }

    #[test]
    fn test_messaging_client_new() {
        let client = MessagingClient::new("127.0.0.1:9000");
        assert_eq!(client.bootstrap_addr, "127.0.0.1:9000");
    }
}
