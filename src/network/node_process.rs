//! Blockchain node process — the main event loop.
//!
//! Each node runs as a separate OS process (or tokio task for testing).
//! The event loop:
//! 1. Accepts incoming TCP connections and handles messages
//! 2. Periodically checks if it's this node's turn to produce a block
//! 3. On startup: generates keys, connects to peers, syncs chain, registers on-chain
//!
//! ## Usage
//!
//! ```text
//! cargo run -- node --node-id 0 --port 8000 --peers 8001,8002
//! ```

use std::num::NonZeroUsize;
use std::sync::Arc;

use lru::LruCache;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::time::{interval, Duration};

use crate::blockchain::block::Block;
use crate::blockchain::chain::Blockchain;
use crate::blockchain::transaction::{RegisterNodeTx, Transaction};
use crate::crypto::hybrid::NodeCryptoType;
use crate::crypto::hybrid_sig::HybridSigningKey;
use crate::error::{BlockchainError, BlockchainResult, NetworkError};
use crate::network::peer::PeerManager;
use crate::network::protocol::{read_message, write_message, NetMessage};
use crate::onion::message::{unwrap_layer, UnwrapResult};
#[cfg(test)]
use crate::onion::node::NodeCryptoTypeTag;
use crate::onion::node::{assign_node_role, NodeId, OnionNode};

/// Configuration for a blockchain node.
#[derive(Clone, Debug)]
pub struct NodeConfig {
    /// Unique node identifier.
    pub node_id: NodeId,
    /// TCP port to listen on.
    pub port: u16,
    /// Ports of peer nodes to connect to on startup.
    pub peer_ports: Vec<u16>,
    /// PQC node interval for circuit building.
    pub pqc_interval: usize,
    /// Block production interval in milliseconds.
    pub block_interval_ms: u64,
}

impl NodeConfig {
    /// This node's listen address.
    pub fn listen_addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Peer addresses derived from peer_ports.
    pub fn peer_addrs(&self) -> Vec<String> {
        self.peer_ports
            .iter()
            .map(|p| format!("127.0.0.1:{}", p))
            .collect()
    }
}

/// Maximum entries in the seen-blocks / seen-txs LRU caches.
/// 4 096 hashes × 32 bytes ≈ 128 KiB — negligible memory.
pub const SEEN_CACHE_CAP: usize = 4096;

/// Shared node state protected by async mutexes.
pub struct NodeState {
    pub blockchain: Blockchain,
    pub config: NodeConfig,
    /// Bounded LRU cache of block hashes this node has already observed.
    /// Prevents the gossip storm from re-processing the same block and
    /// caps memory usage on long-running nodes.
    pub seen_blocks: LruCache<[u8; 32], ()>,
    /// Bounded LRU cache of transaction hashes to prevent duplicate processing.
    pub seen_transactions: LruCache<[u8; 32], ()>,
}

/// Encode an onion layer plaintext as `[2B BE next_hop_len][next_hop utf8][inner]`.
pub fn encode_onion_layer(next_hop: &str, inner: &[u8]) -> Vec<u8> {
    let addr = next_hop.as_bytes();
    let mut out = Vec::with_capacity(2 + addr.len() + inner.len());
    out.extend_from_slice(&(addr.len() as u16).to_be_bytes());
    out.extend_from_slice(addr);
    out.extend_from_slice(inner);
    out
}

/// Decode an onion layer plaintext. Returns (next_hop, inner).
pub fn decode_onion_layer(data: &[u8]) -> Result<(String, Vec<u8>), NetworkError> {
    if data.len() < 2 {
        return Err(NetworkError::ProtocolError("layer too short".into()));
    }
    let addr_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() < 2 + addr_len {
        return Err(NetworkError::ProtocolError("bad layer len".into()));
    }
    let next_hop = String::from_utf8(data[2..2 + addr_len].to_vec())
        .map_err(|e| NetworkError::ProtocolError(format!("bad addr utf8: {e}")))?;
    let inner = data[2 + addr_len..].to_vec();
    Ok((next_hop, inner))
}

async fn request_chain(addr: &str) -> Result<Vec<Block>, NetworkError> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    write_message(&mut stream, &NetMessage::RequestChainSync).await?;
    match read_message(&mut stream).await? {
        Some(NetMessage::ChainSyncResponse { blocks }) => Ok(blocks),
        _ => Err(NetworkError::ProtocolError(
            "Expected chain sync response".into(),
        )),
    }
}

async fn start_chain(
    config: &NodeConfig,
    signing_key: &HybridSigningKey,
) -> Result<Blockchain, Box<dyn std::error::Error>> {
    if config.node_id == 0 || config.peer_ports.is_empty() {
        return Ok(Blockchain::new(signing_key, config.node_id)?);
    }

    // Only this outbound connection to the configured seed can establish trust.
    // Never learn a new genesis from unsolicited gossip or a longer fork.
    let seed = &config.peer_addrs()[0];
    for _ in 0..10 {
        match tokio::time::timeout(Duration::from_secs(2), request_chain(seed)).await {
            Ok(Ok(blocks)) => {
                let genesis = blocks.first().ok_or_else(|| {
                    BlockchainError::InvalidBlock("Missing bootstrap genesis".into())
                })?;
                let mut chain = Blockchain::from_trusted_genesis(genesis.clone())?;
                chain.sync_chain(blocks)?;
                return Ok(chain);
            }
            Ok(Err(NetworkError::Io(e))) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => return Err(format!("Bootstrap timeout at {seed}").into()),
        }
    }
    Err(format!("Could not reach bootstrap node at {seed}").into())
}

/// Run a blockchain node.
///
/// This is the main entry point for a node process. It:
/// 1. Generates a hybrid signing key
/// 2. Initializes the blockchain with a genesis block
/// 3. Starts the TCP listener
/// 4. Connects to peers and announces itself
/// 5. Registers itself on-chain
/// 6. Enters the main event loop (accept connections + produce blocks)
pub async fn run_node(config: NodeConfig) -> Result<(), Box<dyn std::error::Error>> {
    log::info!(
        "Node {} starting on port {} (peers: {:?})",
        config.node_id, config.port, config.peer_ports
    );

    // Generate signing key
    let signing_key = HybridSigningKey::generate()
        .map_err(|e| format!("Key generation failed: {e}"))?;

    let blockchain = start_chain(&config, &signing_key).await?;

    let signing_key = Arc::new(signing_key);

    // Build this node's onion routing identity. Crypto type is assigned
    // deterministically from node_id and pqc_interval so all peers can
    // infer it consistently from registration data.
    let role = assign_node_role(config.node_id as usize, config.pqc_interval);
    let onion_node = match role {
        NodeCryptoType::Classical => OnionNode::new_classical(config.node_id),
        NodeCryptoType::Pqc => OnionNode::new_pqc(config.node_id)
            .map_err(|e| format!("PQC keygen failed: {e}"))?,
        NodeCryptoType::Hybrid => OnionNode::new_hybrid(config.node_id)
            .map_err(|e| format!("Hybrid keygen failed: {e}"))?,
    };
    let onion_node = Arc::new(tokio::sync::RwLock::new(onion_node));
    log::info!(
        "Node {}: onion identity {:?}",
        config.node_id, onion_node.read().await.crypto_type
    );

    let node_state = Arc::new(Mutex::new(NodeState {
        blockchain,
        config: config.clone(),
        seen_blocks: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
        seen_transactions: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
    }));

    let peer_manager = Arc::new(PeerManager::new(
        config.node_id,
        config.listen_addr(),
    ));

    // Start TCP listener
    let listener = TcpListener::bind(config.listen_addr())
        .await
        .map_err(|e| format!("Failed to bind port {}: {e}", config.port))?;

    log::info!("Node {} listening on {}", config.node_id, config.listen_addr());

    // Connect to peers after a short delay (let them start up)
    let pm_clone = peer_manager.clone();
    let state_clone = node_state.clone();
    let sk_clone = signing_key.clone();
    let on_clone = onion_node.clone();
    let config_clone = config.clone();
    tokio::spawn(async move {
        // Brief delay to let peer nodes start
        tokio::time::sleep(Duration::from_millis(500 + config_clone.node_id * 200)).await;

        // Connect to each peer and send Hello
        for peer_addr in config_clone.peer_addrs() {
            log::info!("Node {}: connecting to peer {}", config_clone.node_id, peer_addr);

            let hello = NetMessage::Hello {
                node_id: config_clone.node_id,
                listen_addr: config_clone.listen_addr(),
            };

            match pm_clone.send_to_addr(&peer_addr, &hello).await {
                Ok(()) => {
                    log::info!("Node {}: sent Hello to {}", config_clone.node_id, peer_addr);
                }
                Err(e) => {
                    log::warn!(
                        "Node {}: could not reach peer {}: {}",
                        config_clone.node_id, peer_addr, e
                    );
                }
            }
        }

        // Catch up on blocks produced between startup and the Hello exchange.
        if config_clone.node_id != 0 {
            if let Some(seed) = config_clone.peer_addrs().first() {
                if let Ok(Ok(blocks)) =
                    tokio::time::timeout(Duration::from_secs(2), request_chain(seed)).await
                {
                    let mut s = state_clone.lock().await;
                    if blocks.len() > s.blockchain.blocks.len() {
                        if let Err(e) = s.blockchain.sync_chain(blocks) {
                            log::warn!("Rejected startup sync: {e}");
                        }
                    }
                }
            }
        }

        // Register self on-chain and broadcast to peers
        match register_self(&state_clone, &sk_clone, &on_clone).await {
            Ok(tx) => {
                // Broadcast registration to all known peers
                pm_clone.broadcast(&NetMessage::NewTransaction(tx.clone())).await;
                
                // ALSO explicitly broadcast to bootstrap peers via address.
                // This guarantees the bootstrap node receives our registration
                // even if the Hello handshake TCP reply hasn't fully arrived yet.
                let new_tx_msg = NetMessage::NewTransaction(tx);
                for peer_addr in config_clone.peer_addrs() {
                    let _ = pm_clone.send_to_addr(&peer_addr, &new_tx_msg).await;
                }
            }
            Err(e) => {
                log::error!("Node {}: self-registration failed: {}", config_clone.node_id, e);
            }
        }
    });

    // Block production timer
    let state_for_timer = node_state.clone();
    let sk_for_timer = signing_key.clone();
    let pm_for_timer = peer_manager.clone();
    let config_for_timer = config.clone();
    tokio::spawn(async move {
        // Wait for registration to complete
        tokio::time::sleep(Duration::from_millis(2000 + config_for_timer.node_id * 200)).await;

        let mut tick = interval(Duration::from_millis(config_for_timer.block_interval_ms));
        loop {
            tick.tick().await;

            let mut state = state_for_timer.lock().await;
            if state.blockchain.is_my_turn(config_for_timer.node_id) {
                match state.blockchain.produce_block(
                    &sk_for_timer,
                    config_for_timer.node_id,
                ) {
                    Ok(block) => {
                        let block_num = block.header.block_number;
                        let tx_count = block.transactions.len();
                        let block_hash = block.hash();
                        log::info!(
                            "Node {}: produced block #{} ({} txs)",
                            config_for_timer.node_id, block_num, tx_count
                        );
                        // Mark our own block as seen so when peers
                        // re-gossip it back to us, the dedupe cache drops
                        // it instead of treating it as a stale duplicate.
                        state.seen_blocks.put(block_hash, ());
                        // Broadcast to peers
                        let msg = NetMessage::NewBlock(block);
                        drop(state); // release lock before network I/O
                        pm_for_timer.broadcast(&msg).await;
                    }
                    Err(BlockchainError::WrongValidator { .. }) => {
                        // Not our turn — this is normal
                    }
                    Err(e) => {
                        log::error!(
                            "Node {}: block production failed: {}",
                            config_for_timer.node_id, e
                        );
                    }
                }
            }
        }
    });

    // Main accept loop
    loop {
        let (mut stream, peer_addr) = listener.accept().await?;
        let state = node_state.clone();
        let pm = peer_manager.clone();
        let on = onion_node.clone();
        let sk = signing_key.clone();
        let node_id = config.node_id;

        tokio::spawn(async move {
            // Read all messages from this connection
            while let Ok(Some(msg)) = read_message(&mut stream).await {
                if let Err(e) = handle_message(
                    node_id, msg, &state, &pm, &on, &sk, &mut stream,
                ).await {
                    log::warn!(
                        "Node {}: error handling message from {}: {}",
                        node_id, peer_addr, e
                    );
                    break;
                }
            }
        });
    }
}

/// Handle a single incoming network message.
async fn handle_message(
    node_id: NodeId,
    msg: NetMessage,
    state: &Arc<Mutex<NodeState>>,
    peer_manager: &Arc<PeerManager>,
    onion_node: &Arc<tokio::sync::RwLock<OnionNode>>,
    signing_key: &Arc<HybridSigningKey>,
    stream: &mut tokio::net::TcpStream,
) -> Result<(), NetworkError> {
    match msg {
        NetMessage::Hello { node_id: peer_id, listen_addr } => {
            log::info!(
                "Node {}: received Hello from node {} at {}",
                node_id, peer_id, listen_addr
            );
            if peer_manager.add_peer(peer_id, listen_addr).await {
                let reply = NetMessage::Hello {
                    node_id: peer_manager.node_id,
                    listen_addr: peer_manager.listen_addr.clone(),
                };
                let _ = peer_manager.send_to(peer_id, &reply).await;
            }
            Ok(())
        }

        NetMessage::NewTransaction(tx) => {
            let mut s = state.lock().await;
            match s.blockchain.add_transaction(tx) {
                Ok(()) => {
                    log::debug!("Node {}: accepted new transaction", node_id);
                }
                Err(e) => {
                    log::warn!("Node {}: rejected transaction: {}", node_id, e);
                }
            }
            Ok(())
        }

        NetMessage::NewBlock(block) => {
            let block_num = block.header.block_number;
            let block_hash = block.hash();
            let mut s = state.lock().await;

            // A block can come back through several peers after we accept it.
            if s.seen_blocks.get(&block_hash).is_some() {
                drop(s);
                log::debug!(
                    "Node {}: dropping duplicate block #{} ({})",
                    node_id, block_num, hex::encode(&block_hash[..8])
                );
                return Ok(());
            }
            let result = s.blockchain.receive_block(block.clone());
            // The signature isn't part of the header hash. Cache only verified blocks.
            if result.is_ok() {
                s.seen_blocks.put(block_hash, ());
            }
            let height = s.blockchain.height();
            drop(s); // release lock before network I/O

            match result {
                Ok(()) => {
                    log::info!(
                        "Node {}: accepted block #{} (height: {})",
                        node_id, block_num, height
                    );
                    // Gossip: Re-broadcast the newly accepted block to our
                    // peers exactly once (thanks to the seen_blocks guard
                    // above, we will never re-broadcast the same hash twice).
                    peer_manager.broadcast(&NetMessage::NewBlock(block)).await;
                }
                Err(e) => {
                    log::warn!(
                        "Node {}: rejected block #{}: {}",
                        node_id, block_num, e
                    );
                }
            }
            Ok(())
        }

        NetMessage::RequestChainSync => {
            log::info!("Node {}: chain sync requested", node_id);
            let s = state.lock().await;
            let blocks = s.blockchain.blocks.clone();
            drop(s);

            let response = NetMessage::ChainSyncResponse { blocks };
            write_message(stream, &response).await?;
            Ok(())
        }

        NetMessage::ChainSyncResponse { blocks } => {
            log::info!(
                "Node {}: received chain sync ({} blocks)",
                node_id, blocks.len()
            );
            let mut s = state.lock().await;

            if blocks.len() > s.blockchain.blocks.len() {
                s.blockchain
                    .sync_chain(blocks)
                    .map_err(|e| NetworkError::ProtocolError(format!("Invalid chain: {e}")))?;
                log::info!(
                    "Node {}: chain synced to height {}",
                    node_id,
                    s.blockchain.height()
                );
            }
            Ok(())
        }

        NetMessage::QueryNodes => {
            let s = state.lock().await;
            let nodes = s.blockchain.state.registered_node_infos();
            drop(s);

            let response = NetMessage::NodesResponse { nodes };
            write_message(stream, &response).await?;
            Ok(())
        }

        NetMessage::NodesResponse { nodes } => {
            log::info!(
                "Node {}: received {} registered nodes",
                node_id, nodes.len()
            );
            // Register peer addresses from the node list
            for node_info in &nodes {
                peer_manager.add_peer(node_info.node_id, node_info.listen_addr.clone()).await;
            }
            Ok(())
        }

        NetMessage::OnionForward { data, next_hop: _ } => {
            log::info!(
                "Node {}: received onion forward ({} bytes)",
                node_id, data.len()
            );

            // Peel one encryption layer using our onion keys.
            let on_read = onion_node.read().await;
            let peeled = match unwrap_layer(&*on_read, &data, false) {
                Ok(UnwrapResult::Relay { next_layer_data }) => next_layer_data,
                Ok(UnwrapResult::Exit { plaintext }) => plaintext,
                Err(e) => {
                    log::warn!("Node {}: onion unwrap failed: {}", node_id, e);
                    return Ok(());
                }
            };

            // Decoded plaintext = [2B next_hop_len][next_hop][inner]
            let (next_hop_addr, inner) = match decode_onion_layer(&peeled) {
                Ok(x) => x,
                Err(e) => {
                    log::warn!("Node {}: onion decode failed: {}", node_id, e);
                    return Ok(());
                }
            };

            if next_hop_addr.is_empty() {
                // Exit node — `inner` is the final plaintext.
                use sha2::{Digest, Sha256};
                let hash: [u8; 32] = Sha256::digest(&inner).into();
                log::info!(
                    "Node {}: ★ message delivered ({} bytes, hash={}): {:?}",
                    node_id,
                    inner.len(),
                    hex::encode(&hash[..8]),
                    String::from_utf8_lossy(&inner)
                );
                // Notify peers that the message was delivered (for audit).
                peer_manager
                    .broadcast(&NetMessage::OnionDelivered { message_hash: hash })
                    .await;
            } else {
                log::info!(
                    "Node {}: forwarding onion to next hop {}",
                    node_id, next_hop_addr
                );
                let fwd = NetMessage::OnionForward {
                    data: inner,
                    next_hop: String::new(),
                };
                if let Err(e) = peer_manager.send_to_addr(&next_hop_addr, &fwd).await {
                    log::warn!(
                        "Node {}: failed to forward onion to {}: {}",
                        node_id, next_hop_addr, e
                    );
                }
            }
            Ok(())
        }

        NetMessage::OnionDelivered { message_hash } => {
            log::info!(
                "Node {}: message delivered (hash: {})",
                node_id, hex::encode(&message_hash[..8])
            );
            Ok(())
        }

        NetMessage::SetThreatLevel(level) => {
            let mut s = state.lock().await;
            if s.blockchain.state.threat_level == level {
                return Ok(()); // Already processed, prevent infinite gossip loops
            }
            
            let role = assign_node_role(node_id as usize, level.pqc_interval());
            let mut onion = onion_node.write().await;
            let rotation = if onion.crypto_type == role {
                None
            } else {
                let next = match role {
                    NodeCryptoType::Classical => Ok(OnionNode::new_classical(node_id)),
                    NodeCryptoType::Pqc => OnionNode::new_pqc(node_id),
                    NodeCryptoType::Hybrid => OnionNode::new_hybrid(node_id),
                }
                .map_err(|e| NetworkError::ProtocolError(format!("Key rotation failed: {e}")))?;

                // Keep the old keys usable if signing or queueing the update fails.
                let tx = queue_registration(&mut s, signing_key, &next).map_err(|e| {
                    NetworkError::ProtocolError(format!("Registration failed: {e}"))
                })?;
                *onion = next;
                Some(tx)
            };
            s.blockchain.state.threat_level = level;
            s.config.pqc_interval = level.pqc_interval();
            drop(onion);
            drop(s);

            if let Some(tx) = rotation {
                peer_manager
                    .broadcast(&NetMessage::NewTransaction(tx))
                    .await;
            }
            peer_manager.broadcast(&NetMessage::SetThreatLevel(level)).await;
            Ok(())
        }

        NetMessage::QueryState => {
            let s = state.lock().await;
            let (classical_nodes, pqc_nodes, hybrid_nodes) = s.blockchain.state.node_counts();
            let response = NetMessage::StateResponse {
                height: s.blockchain.height(),
                threat_level: s.blockchain.state.threat_level,
                classical_nodes,
                pqc_nodes,
                hybrid_nodes,
                total_circuits: s.blockchain.state.circuit_registry.len(),
                total_messages: s.blockchain.state.message_log.len(),
                validator_count: s.blockchain.consensus.validator_count(),
            };
            drop(s);
            write_message(stream, &response).await?;
            Ok(())
        }

        NetMessage::RequestMerkleProof { tx_hash } => {
            let s = state.lock().await;
            let mut found_proof = None;
            let mut root = [0u8; 32];
            let mut block_number = 0;
            let mut timestamp = 0;

            for block in &s.blockchain.blocks {
                if let Some(idx) = block.transactions.iter().position(|tx| tx.tx_hash() == tx_hash) {
                    found_proof = block.merkle_tree().proof(idx);
                    root = block.header.merkle_root;
                    block_number = block.header.block_number;
                    timestamp = block.header.timestamp;
                    break;
                }
            }
            drop(s);

            let response = NetMessage::MerkleProofResponse {
                proof: found_proof,
                root,
                block_number,
                timestamp,
            };
            write_message(stream, &response).await?;
            Ok(())
        }

        NetMessage::StateResponse { .. } | NetMessage::MerkleProofResponse { .. } => {
            log::debug!("Node {}: ignoring client response message", node_id);
            Ok(())
        }
    }
}

/// Hold the state lock from sequence allocation through insertion. Startup and
/// a policy change can otherwise sign two different registrations with the same number.
fn queue_registration(
    state: &mut NodeState,
    signing_key: &HybridSigningKey,
    onion: &OnionNode,
) -> BlockchainResult<Transaction> {
    let info = onion.public_info();
    let mut reg = RegisterNodeTx {
        node_id: info.id,
        sequence: state.blockchain.next_registration_sequence(info.id)?,
        crypto_type: info.crypto_type,
        classical_pk: info.classical_pk_bytes,
        pqc_pk: info.pqc_pk_bytes,
        verifying_key: signing_key.verifying_key().to_bytes(),
        listen_addr: state.config.listen_addr(),
        timestamp: chrono::Utc::now().timestamp_millis(),
        signature: vec![],
    };
    reg.signature = signing_key.sign(&reg.signable_bytes())?.to_bytes();
    let tx = Transaction::RegisterNode(reg);
    state.blockchain.add_transaction(tx.clone())?;
    Ok(tx)
}

async fn register_self(
    state: &Mutex<NodeState>,
    signing_key: &HybridSigningKey,
    onion_node: &tokio::sync::RwLock<OnionNode>,
) -> BlockchainResult<Transaction> {
    let mut s = state.lock().await;
    let onion = onion_node.read().await;
    queue_registration(&mut s, signing_key, &onion)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    async fn test_node_config() {
        let config = NodeConfig {
            node_id: 0,
            port: 8000,
            peer_ports: vec![8001, 8002],
            pqc_interval: 3,
            block_interval_ms: 5000,
        };

        assert_eq!(config.listen_addr(), "127.0.0.1:8000");
        assert_eq!(config.peer_addrs(), vec!["127.0.0.1:8001", "127.0.0.1:8002"]);
    }

    #[tokio::test]
    async fn test_register_self() {
        let signing_key = HybridSigningKey::generate().unwrap();
        let blockchain = Blockchain::new(&signing_key, 0).unwrap();

        let config = NodeConfig {
            node_id: 0,
            port: 9900,
            peer_ports: vec![],
            pqc_interval: 3,
            block_interval_ms: 5000,
        };

        let signing_key = Arc::new(signing_key);
        let onion = Arc::new(tokio::sync::RwLock::new(OnionNode::new_classical(0)));
        let state = Arc::new(Mutex::new(NodeState {
            blockchain,
            config: config.clone(),
            seen_blocks: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
            seen_transactions: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
        }));

        let tx = register_self(&state, &signing_key, &onion).await.unwrap();

        let s = state.lock().await;
        assert_eq!(s.blockchain.pending_txs.len(), 1);
        match &tx {
            Transaction::RegisterNode(reg) => {
                assert_eq!(reg.node_id, 0);
                assert_eq!(reg.listen_addr, "127.0.0.1:9900");
            }
            _ => panic!("Expected RegisterNode transaction"),
        }
    }

    #[tokio::test]
    async fn test_two_node_handshake() {
        // Start node 0
        let config0 = NodeConfig {
            node_id: 0,
            port: 0, // OS-assigned
            peer_ports: vec![],
            pqc_interval: 3,
            block_interval_ms: 60000, // long interval — we control block production
        };

        let sk0 = HybridSigningKey::generate().unwrap();
        let bc0 = Blockchain::new(&sk0, 0).unwrap();
        let state0 = Arc::new(Mutex::new(NodeState {
            blockchain: bc0,
            config: config0.clone(),
            seen_blocks: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
            seen_transactions: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
        }));

        let pm0 = Arc::new(PeerManager::new(0, "127.0.0.1:0".into()));
        let on0 = Arc::new(tokio::sync::RwLock::new(OnionNode::new_classical(0)));
        let listener0 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr0 = listener0.local_addr().unwrap().to_string();

        // Accept one connection on node 0
        let state0_clone = state0.clone();
        let pm0_clone = pm0.clone();
        let on0_clone = on0.clone();
        let sk0_clone = Arc::new(sk0);
        let accept_handle = tokio::spawn(async move {
            let (mut stream, _) = listener0.accept().await.unwrap();
            if let Ok(Some(msg)) = read_message(&mut stream).await {
                handle_message(0, msg, &state0_clone, &pm0_clone, &on0_clone, &sk0_clone, &mut stream)
                    .await
                    .unwrap();
            }
        });

        // Node 1 sends Hello to node 0
        let pm1 = PeerManager::new(1, "127.0.0.1:0".into());
        let hello = NetMessage::Hello {
            node_id: 1,
            listen_addr: "127.0.0.1:9901".into(),
        };
        pm1.send_to_addr(&addr0, &hello).await.unwrap();

        // Wait for the handler to complete
        timeout(Duration::from_secs(2), accept_handle)
            .await
            .unwrap()
            .unwrap();

        // Verify node 0 knows about node 1
        assert_eq!(pm0.peer_count().await, 1);
        assert_eq!(
            pm0.peer_addr(1).await.unwrap(),
            "127.0.0.1:9901"
        );
    }

    // ─── Phase 3C/3D: onion layer encoding ─────────────────────────────────

    #[test]
    fn test_onion_layer_roundtrip_with_addr() {
        let encoded = encode_onion_layer("127.0.0.1:9001", b"inner-ciphertext-bytes");
        let (hop, inner) = decode_onion_layer(&encoded).unwrap();
        assert_eq!(hop, "127.0.0.1:9001");
        assert_eq!(inner, b"inner-ciphertext-bytes");
    }

    #[test]
    fn test_onion_layer_roundtrip_exit_marker() {
        // Exit layer: empty next_hop, plaintext inside
        let encoded = encode_onion_layer("", b"Hello quantum world");
        let (hop, inner) = decode_onion_layer(&encoded).unwrap();
        assert!(hop.is_empty());
        assert_eq!(inner, b"Hello quantum world");
    }

    #[test]
    fn test_onion_layer_decode_rejects_short_input() {
        // Less than 2 bytes (no length prefix) must error
        assert!(decode_onion_layer(&[]).is_err());
        assert!(decode_onion_layer(&[0x00]).is_err());
    }

    #[test]
    fn test_onion_layer_decode_rejects_truncated_addr() {
        // Length prefix says 10 bytes but body only has 3
        let bad = vec![0x00, 0x0A, b'a', b'b', b'c'];
        assert!(decode_onion_layer(&bad).is_err());
    }

    #[test]
    fn test_onion_layer_empty_inner() {
        let encoded = encode_onion_layer("127.0.0.1:9002", &[]);
        let (hop, inner) = decode_onion_layer(&encoded).unwrap();
        assert_eq!(hop, "127.0.0.1:9002");
        assert!(inner.is_empty());
    }

    // ─── Phase 3D: dynamic PQC density / threat levels ─────────────────────

    #[test]
    fn test_threat_level_to_pqc_interval_mapping() {
        use crate::blockchain::state::ThreatLevel;
        assert_eq!(ThreatLevel::Low.pqc_interval(), 4);       // 25%
        assert_eq!(ThreatLevel::Medium.pqc_interval(), 3);    // 33%
        assert_eq!(ThreatLevel::High.pqc_interval(), 2);      // 50%
        assert_eq!(ThreatLevel::Critical.pqc_interval(), 1);  // 100%
    }

    #[test]
    fn test_role_assignment_changes_with_threat_level() {
        // Critical: every node PQC
        for i in 0..5 {
            assert_eq!(assign_node_role(i, 1), NodeCryptoType::Pqc);
        }
        // Low: only every 4th node PQC (positions 3, 7, 11...)
        assert_eq!(assign_node_role(0, 4), NodeCryptoType::Classical);
        assert_eq!(assign_node_role(3, 4), NodeCryptoType::Pqc);
        // High: every 2nd node PQC (positions 1, 3, 5...)
        assert_eq!(assign_node_role(0, 2), NodeCryptoType::Classical);
        assert_eq!(assign_node_role(1, 2), NodeCryptoType::Pqc);
    }

    #[test]
    fn test_cryptographic_agility_detects_role_mismatch() {
        // Given a node currently in Classical mode under pqc_interval=4 (Low),
        // raising threat to Critical (pqc_interval=1) must require a PQC role.
        let node_id: NodeId = 0;
        let prior_role = assign_node_role(node_id as usize, 4);
        let new_role = assign_node_role(node_id as usize, 1);
        assert_eq!(prior_role, NodeCryptoType::Classical);
        assert_eq!(new_role, NodeCryptoType::Pqc);
        assert_ne!(prior_role, new_role, "Agility must trigger re-keying");
    }

    // ─── Phase 3D: Threat-adaptive reconfiguration end-to-end key rotation ─

    #[tokio::test]
    async fn test_set_threat_level_triggers_key_rotation() {
        use crate::blockchain::state::ThreatLevel;

        // Build a standalone node state in Low threat (pqc_interval=4).
        // Node 0 starts classical; raising threat to Critical must flip its
        // onion identity to PQC and broadcast a re-registration transaction.
        let signing_key = Arc::new(HybridSigningKey::generate().unwrap());
        let blockchain = Blockchain::new(&signing_key, 0).unwrap();
        let config = NodeConfig {
            node_id: 0,
            port: 0,
            peer_ports: vec![],
            pqc_interval: 4, // Low
            block_interval_ms: 60_000,
        };
        let state = Arc::new(Mutex::new(NodeState {
            blockchain,
            config: config.clone(),
            seen_blocks: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
            seen_transactions: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
        }));
        let onion = Arc::new(tokio::sync::RwLock::new(OnionNode::new_classical(0)));
        let pm = Arc::new(PeerManager::new(0, "127.0.0.1:0".into()));

        // Sanity: we start Classical
        assert_eq!(onion.read().await.crypto_type, NodeCryptoType::Classical);

        // Bind a local listener we never read from — handle_message needs a
        // stream placeholder only. We pass a self-connected TcpStream so
        // writes don't blow up if the handler writes nothing to it.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let mut client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _server = accept.await.unwrap();

        let first = register_self(&state, &signing_key, &onion).await.unwrap();
        state
            .lock()
            .await
            .blockchain
            .produce_block(&signing_key, 0)
            .unwrap();

        // Dispatch SetThreatLevel(Critical) through the real handler
        handle_message(
            0,
            NetMessage::SetThreatLevel(ThreatLevel::Critical),
            &state,
            &pm,
            &onion,
            &signing_key,
            &mut client_stream,
        )
        .await
        .unwrap();

        {
            let mut s = state.lock().await;
            assert_eq!(s.blockchain.state.threat_level, ThreatLevel::Critical);
            assert_eq!(s.config.pqc_interval, 1);
            s.blockchain.produce_block(&signing_key, 0).unwrap();
            let registered = &s.blockchain.state.node_registry[&0];
            assert_eq!(registered.sequence, 2);
            assert_eq!(registered.info.crypto_type, NodeCryptoTypeTag::Pqc);
            assert!(matches!(
                s.blockchain.add_transaction(first),
                Err(BlockchainError::StaleRegistration { .. })
            ));
        }

        // Onion identity must have rotated to PQC
        assert_eq!(onion.read().await.crypto_type, NodeCryptoType::Pqc);
    }

    // ─── Gossip dedupe (block re-broadcast storm fix) ──────────────────────

    #[tokio::test]
    async fn test_duplicate_block_is_dropped_silently() {
        let signing_key = Arc::new(HybridSigningKey::generate().unwrap());
        let mut producer = Blockchain::new(&signing_key, 0).unwrap();
        let block: Block = producer.produce_block(&signing_key, 0).unwrap();
        let block_hash = block.hash();

        let receiver = Blockchain::from_trusted_genesis(producer.blocks[0].clone()).unwrap();
        let config = NodeConfig {
            node_id: 1,
            port: 0,
            peer_ports: vec![],
            pqc_interval: 3,
            block_interval_ms: 60_000,
        };
        let state = Arc::new(Mutex::new(NodeState {
            blockchain: receiver,
            config: config.clone(),
            seen_blocks: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
            seen_transactions: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
        }));
        let onion = Arc::new(tokio::sync::RwLock::new(OnionNode::new_classical(1)));
        let pm = Arc::new(PeerManager::new(1, "127.0.0.1:0".into()));

        // Dummy stream
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let mut client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _server = accept.await.unwrap();

        let mut invalid = block.clone();
        invalid.header.signature.clear();
        for candidate in [invalid, block.clone(), block] {
            handle_message(
                1,
                NetMessage::NewBlock(candidate),
                &state,
                &pm,
                &onion,
                &signing_key,
                &mut client_stream,
            )
            .await
            .unwrap();
        }
        let s = state.lock().await;
        assert_eq!(s.blockchain.height(), 2);
        assert_eq!(
            s.seen_blocks.len(),
            1,
            "Dedupe cache must record the block exactly once across both deliveries"
        );
        assert!(
            s.seen_blocks.peek(&block_hash).is_some(),
            "Cached hash must match the block we delivered"
        );
    }

    #[tokio::test]
    async fn test_set_threat_level_idempotent_no_rekey() {
        // Re-applying the same threat level must NOT rotate keys or queue a tx
        use crate::blockchain::state::ThreatLevel;

        let signing_key = Arc::new(HybridSigningKey::generate().unwrap());
        let blockchain = Blockchain::new(&signing_key, 0).unwrap();
        let config = NodeConfig {
            node_id: 0,
            port: 0,
            peer_ports: vec![],
            pqc_interval: 3, // Medium
            block_interval_ms: 60_000,
        };
        let state = Arc::new(Mutex::new(NodeState {
            blockchain,
            config: config.clone(),
            seen_blocks: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
            seen_transactions: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
        }));
        let onion = Arc::new(tokio::sync::RwLock::new(OnionNode::new_classical(0)));
        let pm = Arc::new(PeerManager::new(0, "127.0.0.1:0".into()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let mut client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _server = accept.await.unwrap();

        // state starts at default (Medium) — sending Medium again must no-op
        handle_message(
            0,
            NetMessage::SetThreatLevel(ThreatLevel::Medium),
            &state,
            &pm,
            &onion,
            &signing_key,
            &mut client_stream,
        )
        .await
        .unwrap();

        let s = state.lock().await;
        assert_eq!(s.blockchain.state.threat_level, ThreatLevel::Medium);
        assert!(
            s.blockchain.pending_txs.is_empty(),
            "Idempotent threat-level set must NOT queue a new registration tx"
        );
    }

    // ─── Goal 1: LRU eviction tests ─────────────────────────────────────────

    #[tokio::test]
    async fn test_seen_blocks_evicts_oldest() {
        use std::num::NonZeroUsize;

        let cache_cap = 10;
        let mut cache = LruCache::new(NonZeroUsize::new(cache_cap).unwrap());

        // Insert 15 entries (exceeds capacity of 10)
        for i in 0..15u32 {
            let hash: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest(i.to_le_bytes()).into()
            };
            cache.put(hash, ());
        }

        // Should have exactly 10 entries (oldest evicted)
        assert_eq!(cache.len(), 10);

        // The oldest entries (0-4) should have been evicted
        for i in 0..5u32 {
            let hash: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest(i.to_le_bytes()).into()
            };
            assert!(
                cache.peek(&hash).is_none(),
                "Entry {} should have been evicted",
                i
            );
        }

        // The newest entries (5-14) should still be present
        for i in 5..15u32 {
            let hash: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest(i.to_le_bytes()).into()
            };
            assert!(
                cache.peek(&hash).is_some(),
                "Entry {} should still be present",
                i
            );
        }
    }

    #[tokio::test]
    async fn test_seen_transactions_evicts_oldest() {
        use std::num::NonZeroUsize;

        let cache_cap = 10;
        let mut cache = LruCache::new(NonZeroUsize::new(cache_cap).unwrap());

        // Insert 15 entries (exceeds capacity of 10)
        for i in 0..15u32 {
            let hash: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest((i + 1000).to_le_bytes()).into()
            };
            cache.put(hash, ());
        }

        // Should have exactly 10 entries (oldest evicted)
        assert_eq!(cache.len(), 10);

        // The oldest entries (0-4) should have been evicted
        for i in 0..5u32 {
            let hash: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest((i + 1000).to_le_bytes()).into()
            };
            assert!(
                cache.peek(&hash).is_none(),
                "Entry {} should have been evicted",
                i
            );
        }

        // The newest entries (5-14) should still be present
        for i in 5..15u32 {
            let hash: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest((i + 1000).to_le_bytes()).into()
            };
            assert!(
                cache.peek(&hash).is_some(),
                "Entry {} should still be present",
                i
            );
        }
    }
}
