//! The genesis signer is the operator for this local network. A pin is supplied
//! by the caller, never inferred from a reply on the connection being checked.
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::blockchain::block::BlockHash;
use crate::blockchain::state::RegisteredNodeInfo;
use crate::blockchain::{Block, Blockchain, MerkleProof, ThreatLevel};
use crate::crypto::hybrid_sig::{
    hybrid_verify, HybridSignature, HybridSigningKey, HybridVerifyingKey,
};
use crate::error::NetworkError;
use crate::network::protocol::{read_message, write_message, NetMessage};

fn invalid(reason: &str) -> NetworkError {
    NetworkError::ProtocolError(reason.into())
}

fn encode(body: impl Serialize) -> Result<Vec<u8>, NetworkError> {
    serde_json::to_vec(&body).map_err(|e| NetworkError::SerializationError(e.to_string()))
}

fn sign(key: &HybridSigningKey, body: &[u8]) -> Result<Vec<u8>, NetworkError> {
    key.sign(body)
        .map(|s| s.to_bytes())
        .map_err(|_| invalid("Signing failed"))
}

fn verify(genesis: &Block, body: &[u8], bytes: &[u8]) -> Result<(), NetworkError> {
    let key = HybridVerifyingKey::from_bytes(&genesis.header.validator_vk)
        .map_err(|_| invalid("Invalid genesis key"))?;
    let signature =
        HybridSignature::from_bytes(bytes).map_err(|_| invalid("Invalid signature encoding"))?;
    if signature.serialized_size() != bytes.len() {
        return Err(invalid("Trailing signature data"));
    }
    hybrid_verify(body, &signature, &key).map_err(|_| invalid("Invalid operator signature"))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyUpdate {
    pub sequence: u64,
    pub level: ThreatLevel,
    signature: Vec<u8>,
}

impl PolicyUpdate {
    fn body(genesis: &Block, sequence: u64, level: ThreatLevel) -> Result<Vec<u8>, NetworkError> {
        encode(("qho/policy/v1", genesis.hash(), sequence, level))
    }

    pub(super) fn issue(
        genesis: &Block,
        previous: u64,
        level: ThreatLevel,
        key: &HybridSigningKey,
    ) -> Result<Self, NetworkError> {
        let sequence = previous
            .checked_add(1)
            .ok_or_else(|| invalid("Policy sequence exhausted"))?;
        let signature = sign(key, &Self::body(genesis, sequence, level)?)?;
        Ok(Self {
            sequence,
            level,
            signature,
        })
    }

    pub(super) fn verify(&self, genesis: &Block) -> Result<(), NetworkError> {
        if self.sequence == 0 {
            return Err(invalid("Missing policy sequence"));
        }
        verify(
            genesis,
            &Self::body(genesis, self.sequence, self.level)?,
            &self.signature,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Query {
    Chain,
    Nodes,
    State,
    Proof([u8; 32]),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Answer {
    Chain {
        blocks: Vec<Block>,
        policy: Option<PolicyUpdate>,
    },
    Nodes(Vec<RegisteredNodeInfo>),
    State {
        height: u64,
        threat_level: ThreatLevel,
        classical_nodes: usize,
        pqc_nodes: usize,
        hybrid_nodes: usize,
        total_circuits: usize,
        total_messages: usize,
        validator_count: usize,
    },
    Proof {
        proof: Option<MerkleProof>,
        root: [u8; 32],
        block_number: u64,
    },
}

impl Query {
    pub(super) fn answer(&self, chain: &Blockchain, policy: Option<PolicyUpdate>) -> Answer {
        match self {
            Self::Chain => Answer::Chain {
                blocks: chain.blocks.clone(),
                policy,
            },
            Self::Nodes => Answer::Nodes(chain.state.registered_node_infos()),
            Self::State => {
                let (classical_nodes, pqc_nodes, hybrid_nodes) = chain.state.node_counts();
                Answer::State {
                    height: chain.height(),
                    threat_level: chain.state.threat_level,
                    classical_nodes,
                    pqc_nodes,
                    hybrid_nodes,
                    total_circuits: chain.state.circuit_registry.len(),
                    total_messages: chain.state.message_log.len(),
                    validator_count: chain.consensus.validator_count(),
                }
            }
            Self::Proof(hash) => {
                for block in &chain.blocks {
                    if let Some(i) = block
                        .transactions
                        .iter()
                        .position(|tx| tx.tx_hash() == *hash)
                    {
                        return Answer::Proof {
                            proof: block.merkle_tree().proof(i),
                            root: block.header.merkle_root,
                            block_number: block.header.block_number,
                        };
                    }
                }
                Answer::Proof {
                    proof: None,
                    root: [0; 32],
                    block_number: 0,
                }
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeedReply {
    genesis: Block,
    answer: Answer,
    signature: Vec<u8>,
}

impl SeedReply {
    // Bind the request as well as the answer. A signed directory from a previous
    // request can already contain obsolete relay keys.
    fn body(
        pin: BlockHash,
        nonce: [u8; 32],
        query: &Query,
        answer: &Answer,
    ) -> Result<Vec<u8>, NetworkError> {
        encode(("qho/seed/v1", pin, nonce, query, answer))
    }

    pub(super) fn issue(
        genesis: Block,
        nonce: [u8; 32],
        query: &Query,
        answer: Answer,
        key: &HybridSigningKey,
    ) -> Result<Self, NetworkError> {
        let signature = sign(key, &Self::body(genesis.hash(), nonce, query, &answer)?)?;
        Ok(Self {
            genesis,
            answer,
            signature,
        })
    }

    fn open(self, pin: BlockHash, nonce: [u8; 32], query: &Query) -> Result<Answer, NetworkError> {
        if self.genesis.hash() != pin || self.genesis.header.validator_id != 0 {
            return Err(invalid("Genesis fingerprint mismatch"));
        }
        let body = Self::body(pin, nonce, query, &self.answer)?;
        verify(&self.genesis, &body, &self.signature)?;
        if let Answer::Chain { blocks, policy } = &self.answer {
            if blocks.first() != Some(&self.genesis) {
                return Err(invalid("Chain does not start at the pinned genesis"));
            }
            if let Some(update) = policy {
                update.verify(&self.genesis)?;
            }
        }
        Ok(self.answer)
    }
}

pub(crate) async fn request(
    addr: &str,
    pin: BlockHash,
    query: Query,
) -> Result<Answer, NetworkError> {
    let mut stream = TcpStream::connect(addr).await?;
    let mut nonce = [0; 32];
    OsRng.fill_bytes(&mut nonce);
    write_message(
        &mut stream,
        &NetMessage::SeedQuery {
            nonce,
            query: query.clone(),
        },
    )
    .await?;
    match read_message(&mut stream).await? {
        Some(NetMessage::SeedReply(reply)) => reply.open(pin, nonce, &query),
        _ => Err(invalid("Expected a signed bootstrap response")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_requires_the_genesis_signer_and_binds_every_field() {
        let key = HybridSigningKey::generate().unwrap();
        let other = HybridSigningKey::generate().unwrap();
        let genesis = Block::genesis(&key, 0).unwrap();
        let update = PolicyUpdate::issue(&genesis, 4, ThreatLevel::High, &key).unwrap();
        update.verify(&genesis).unwrap();
        let mut changed = update.clone();
        changed.sequence += 1;
        assert!(changed.verify(&genesis).is_err());
        changed = update.clone();
        changed.level = ThreatLevel::Low;
        assert!(changed.verify(&genesis).is_err());
        let mut different = genesis.clone();
        different.header.timestamp += 1;
        assert!(update.verify(&different).is_err());
        let unauthorized = PolicyUpdate::issue(&genesis, 4, ThreatLevel::High, &other).unwrap();
        assert!(unauthorized.verify(&genesis).is_err());
        assert!(PolicyUpdate::issue(&genesis, u64::MAX, ThreatLevel::Low, &key).is_err());
        assert!(serde_json::from_str::<NetMessage>(r#"{"SetThreatLevel":"Low"}"#).is_err());
    }

    #[test]
    fn seed_reply_is_bound_to_the_pin_query_nonce_and_payload() {
        let key = HybridSigningKey::generate().unwrap();
        let genesis = Block::genesis(&key, 0).unwrap();
        let pin = genesis.hash();
        let query = Query::Nodes;
        let nonce = [31; 32];
        let reply = SeedReply::issue(genesis, nonce, &query, Answer::Nodes(vec![]), &key).unwrap();
        assert!(reply.clone().open(pin, nonce, &query).is_ok());
        assert!(reply.clone().open([0; 32], nonce, &query).is_err());
        assert!(reply.clone().open(pin, [5; 32], &query).is_err());
        assert!(reply.clone().open(pin, nonce, &Query::State).is_err());
        let mut tampered = reply;
        tampered.answer = Answer::Chain {
            blocks: vec![],
            policy: None,
        };
        assert!(tampered.open(pin, nonce, &query).is_err());
    }

    #[test]
    fn a_snapshot_cannot_substitute_another_genesis() {
        let key = HybridSigningKey::generate().unwrap();
        let genesis = Block::genesis(&key, 0).unwrap();
        let pin = genesis.hash();
        let other = Block::genesis(&HybridSigningKey::generate().unwrap(), 0).unwrap();
        let answer = Answer::Chain {
            blocks: vec![other],
            policy: None,
        };
        let reply = SeedReply::issue(genesis, [2; 32], &Query::Chain, answer, &key).unwrap();
        assert!(reply.open(pin, [2; 32], &Query::Chain).is_err());
    }
}
