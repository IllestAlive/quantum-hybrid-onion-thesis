//! End-to-end ledger checks with independent relay and validator identities.
use quantum_hybrid_onion::blockchain::{
    AnchorCircuitTx, Block, Blockchain, RegisterNodeTx, Transaction,
};
use quantum_hybrid_onion::crypto::hybrid_sig::HybridSigningKey;
use quantum_hybrid_onion::error::BlockchainError;
use quantum_hybrid_onion::onion::node::{NodeCryptoTypeTag, OnionNode};

fn key() -> HybridSigningKey {
    HybridSigningKey::generate().unwrap()
}

fn registration(signer: &HybridSigningKey, node: OnionNode, sequence: u64) -> Transaction {
    let info = node.public_info();
    let mut reg = RegisterNodeTx {
        node_id: info.id,
        sequence,
        crypto_type: info.crypto_type,
        classical_pk: info.classical_pk_bytes,
        pqc_pk: info.pqc_pk_bytes,
        verifying_key: signer.verifying_key().to_bytes(),
        listen_addr: "127.0.0.1:8000".into(),
        timestamp: 1000, // Keep time fixed so only the signed sequence can order updates.
        signature: vec![],
    };
    reg.signature = signer.sign(&reg.signable_bytes()).unwrap().to_bytes();
    Transaction::RegisterNode(reg)
}

fn next_block(chain: &Blockchain, signer: &HybridSigningKey, txs: Vec<Transaction>) -> Block {
    let mut block = Block::new(
        chain.height(),
        chain.tip_hash(),
        txs,
        1001,
        0,
        &signer.verifying_key(),
    );
    block.sign(signer).unwrap();
    block
}

fn registered(signer: &HybridSigningKey) -> Blockchain {
    let mut chain = Blockchain::new(signer, 0).unwrap();
    chain
        .add_transaction(registration(signer, OnionNode::new_classical(0), 1))
        .unwrap();
    chain.produce_block(signer, 0).unwrap();
    chain
}

fn follower(chain: &Blockchain) -> Blockchain {
    Blockchain::from_trusted_genesis(chain.blocks[0].clone()).unwrap()
}

#[test]
fn signer_must_match_the_pinned_or_registered_key() {
    let owner = key();
    let other = key();
    let mut chain = Blockchain::new(&owner, 0).unwrap();
    let mut replica = follower(&chain);
    chain
        .add_transaction(registration(&owner, OnionNode::new_classical(0), 1))
        .unwrap();
    for _ in 0..2 {
        let wrong = next_block(&chain, &other, vec![]);
        let mut history = chain.blocks.clone();
        history.push(wrong.clone());
        assert!(replica.sync_chain(history).is_err());
        assert_eq!(replica.height(), 1);
        let pending = chain.pending_txs.clone();
        assert!(chain.receive_block(wrong).is_err());
        assert!(chain.produce_block(&other, 0).is_err());
        assert_eq!(chain.pending_txs, pending);
        chain.produce_block(&owner, 0).unwrap();
    }
    replica.sync_chain(chain.blocks.clone()).unwrap();
    assert_eq!(replica.tip_hash(), chain.tip_hash());
}

#[test]
fn invalid_registration_rolls_back_the_whole_block_and_sync_batch() {
    let owner = key();
    let mut chain = registered(&owner);
    let mut replica = follower(&chain);
    let pending = registration(&key(), OnionNode::new_classical(2), 1);
    chain.add_transaction(pending.clone()).unwrap();
    let mut invalid = registration(&owner, OnionNode::new_classical(0), 2);
    if let Transaction::RegisterNode(reg) = &mut invalid {
        reg.classical_pk[0] ^= 1;
    }
    let block = next_block(&chain, &owner, vec![pending.clone(), invalid]);
    let tip = chain.tip_hash();
    assert!(matches!(
        chain.receive_block(block.clone()),
        Err(BlockchainError::InvalidTransaction(_))
    ));
    assert_eq!(chain.tip_hash(), tip);
    assert_eq!(chain.state.height, 2);
    assert_eq!(chain.consensus.validators(), &[0]);
    assert_eq!(chain.state.node_registry.len(), 1);
    assert_eq!(chain.pending_txs, vec![pending]);

    let mut history = chain.blocks.clone();
    history.push(block);
    assert!(replica.sync_chain(history).is_err());
    assert_eq!(replica.height(), 1);
    assert!(replica.state.node_registry.is_empty());
    assert_eq!(replica.consensus.validators(), &[0]);
}

#[test]
fn stale_classical_record_cannot_undo_a_hybrid_rotation() {
    let owner = key();
    let mut chain = Blockchain::new(&owner, 0).unwrap();
    let old = registration(&owner, OnionNode::new_classical(0), 1);
    chain.add_transaction(old.clone()).unwrap();
    assert!(chain.add_transaction(old.clone()).is_err());
    assert_eq!(chain.next_registration_sequence(0).unwrap(), 2);
    let hybrid = registration(&owner, OnionNode::new_hybrid(0).unwrap(), 2);
    chain.add_transaction(hybrid.clone()).unwrap();
    chain.produce_block(&owner, 0).unwrap();
    assert_eq!(chain.next_registration_sequence(0).unwrap(), 3);
    for stale in [old.clone(), hybrid] {
        assert!(matches!(
            chain.add_transaction(stale.clone()),
            Err(BlockchainError::StaleRegistration { .. })
        ));
        let block = next_block(&chain, &owner, vec![stale]);
        assert!(chain.receive_block(block.clone()).is_err());
        let mut history = chain.blocks.clone();
        history.push(block);
        assert!(follower(&chain).sync_chain(history).is_err());
    }
    let current = &chain.state.node_registry[&0];
    assert_eq!(current.sequence, 2);
    assert_eq!(current.info.crypto_type, NodeCryptoTypeTag::Hybrid);
    let mut modified = old;
    if let Transaction::RegisterNode(reg) = &mut modified {
        reg.sequence = 3;
    }
    assert!(chain.state.apply_tx(&modified, 2).is_err());
    let authorized = registration(&owner, OnionNode::new_classical(0), 3);
    chain.add_transaction(authorized).unwrap();
    chain.produce_block(&owner, 0).unwrap();
    assert_eq!(chain.state.node_registry[&0].sequence, 3);
}

#[test]
fn pending_updates_survive_sync_only_while_current() {
    let owner = key();
    let mut chain = registered(&owner);
    let mut replica = follower(&chain);
    replica.sync_chain(chain.blocks.clone()).unwrap();
    let second = registration(&owner, OnionNode::new_classical(0), 2);
    let third = registration(&owner, OnionNode::new_classical(0), 3);
    replica.add_transaction(second.clone()).unwrap();
    replica.add_transaction(third.clone()).unwrap();
    chain.add_transaction(second).unwrap();
    chain.produce_block(&owner, 0).unwrap();
    replica.sync_chain(chain.blocks.clone()).unwrap();
    assert_eq!(replica.pending_txs, vec![third]);
    let fourth = registration(&owner, OnionNode::new_classical(0), 4);
    chain.add_transaction(fourth).unwrap();
    replica
        .receive_block(chain.produce_block(&owner, 0).unwrap())
        .unwrap();
    assert!(replica.pending_txs.is_empty());
    assert_eq!(replica.next_registration_sequence(0).unwrap(), 5);
}

#[test]
fn sequence_is_required_and_never_wraps() {
    let owner = key();
    let mut chain = registered(&owner);
    let tx = registration(&owner, OnionNode::new_classical(0), u64::MAX);
    let mut wire = serde_json::to_value(&tx).unwrap();
    wire["RegisterNode"]
        .as_object_mut()
        .unwrap()
        .remove("sequence");
    assert!(serde_json::from_value::<Transaction>(wire).is_err());
    chain.add_transaction(tx).unwrap();
    assert!(chain.next_registration_sequence(0).is_err());
    chain.produce_block(&owner, 0).unwrap();
    assert!(chain.next_registration_sequence(0).is_err());
}

#[test]
fn sync_rejects_forks_and_wrong_proposers() {
    let owner = key();
    let mut chain = registered(&owner);
    let other = key();
    let mut replica = follower(&chain);
    assert!(replica.sync_chain(registered(&other).blocks).is_err());
    chain
        .add_transaction(registration(&other, OnionNode::new_classical(1), 1))
        .unwrap();
    chain.produce_block(&owner, 0).unwrap();
    chain
        .grant_validator(&owner, 1, other.verifying_key().fingerprint())
        .unwrap();
    chain.produce_block(&owner, 0).unwrap(); // grant committed at #3
    chain.produce_block(&owner, 0).unwrap(); // #4 still belongs to genesis
    assert!(chain.produce_block(&owner, 0).is_err());
    let mut history = chain.blocks.clone();
    history.push(next_block(&chain, &owner, vec![]));
    assert!(matches!(
        replica.sync_chain(history),
        Err(BlockchainError::WrongValidator { .. })
    ));
    chain.produce_block(&other, 1).unwrap();
    replica.sync_chain(chain.blocks.clone()).unwrap();
    assert_eq!(replica.tip_hash(), chain.tip_hash());
}

#[test]
fn block_signature_does_not_replace_circuit_creator_signature() {
    let owner = key();
    let mut chain = registered(&owner);
    let anchor = AnchorCircuitTx {
        circuit_id: [9; 32],
        node_ids: vec![0],
        pqc_node_count: 0,
        pqc_ratio: 0.0,
        creator_node_id: 0,
        timestamp: 12,
        signature: vec![],
    };
    let block = next_block(&chain, &owner, vec![Transaction::AnchorCircuit(anchor)]);
    assert!(chain.receive_block(block).is_err());
    assert!(chain.state.circuit_registry.is_empty());
}

#[test]
fn genesis_must_be_signed_and_its_identity_is_reserved() {
    assert!(Blockchain::from_trusted_genesis(Block::deterministic_genesis()).is_err());
    let owner = key();
    let mut chain = Blockchain::new(&owner, 0).unwrap();
    let wrong = registration(&key(), OnionNode::new_classical(0), 1);
    assert!(chain.add_transaction(wrong.clone()).is_err());
    assert!(chain
        .receive_block(next_block(&chain, &owner, vec![wrong]))
        .is_err());
}

#[test]
fn a_second_copy_in_the_same_block_leaves_no_registration() {
    let owner = key();
    let mut chain = Blockchain::new(&owner, 0).unwrap();
    let tx = registration(&owner, OnionNode::new_classical(0), 1);
    let duplicate = next_block(&chain, &owner, vec![tx.clone(), tx]);
    assert!(matches!(
        chain.receive_block(duplicate),
        Err(BlockchainError::StaleRegistration { .. })
    ));
    assert!(chain.state.node_registry.is_empty());
    assert_eq!(chain.consensus.validators(), &[0]);
}

#[test]
fn an_offline_relay_never_takes_a_turn_without_a_grant() {
    let owner = key();
    let stranger = key();
    let mut chain = registered(&owner);
    chain
        .add_transaction(registration(&stranger, OnionNode::new_classical(1), 1))
        .unwrap();
    chain.produce_block(&owner, 0).unwrap();
    assert!(chain.state.get_verifying_key(1).is_some());
    assert_eq!(chain.consensus.validators(), &[0]);
    assert!(!chain.is_my_turn(1));
    assert!(matches!(
        chain.produce_block(&stranger, 1),
        Err(BlockchainError::WrongValidator { .. })
    ));

    // Height 3 would have been the stranger's first turn under automatic admission.
    let mut block = Block::new(
        chain.height(),
        chain.tip_hash(),
        vec![],
        1002,
        1,
        &stranger.verifying_key(),
    );
    block.sign(&stranger).unwrap();
    let mut history = chain.blocks.clone();
    history.push(block.clone());
    assert!(matches!(
        chain.receive_block(block),
        Err(BlockchainError::WrongValidator { .. })
    ));
    let mut replica = follower(&chain);
    assert!(matches!(
        replica.sync_chain(history),
        Err(BlockchainError::WrongValidator { .. })
    ));
    assert_eq!(replica.height(), 1);
    for _ in 0..5 {
        chain.produce_block(&owner, 0).unwrap();
    }
    replica.sync_chain(chain.blocks).unwrap();
    assert_eq!(replica.height(), 8);
    assert_eq!(replica.consensus.validators(), &[0]);
}

#[test]
fn validator_grant_requires_genesis_and_the_registered_signing_key() {
    let owner = key();
    let relay = key();
    let pin = relay.verifying_key().fingerprint();
    let mut chain = registered(&owner);
    assert!(chain.grant_validator(&owner, 1, pin).is_err());
    chain
        .add_transaction(registration(&relay, OnionNode::new_classical(1), 1))
        .unwrap();
    chain.produce_block(&owner, 0).unwrap();
    assert!(chain.grant_validator(&relay, 1, pin).is_err());
    assert!(chain.grant_validator(&owner, 1, [0; 32]).is_err());
    assert_eq!(chain.grant_validator(&owner, 1, pin).unwrap(), 1);
    let grant = chain.pending_txs[0].clone();
    assert!(chain.add_transaction(grant.clone()).is_err());
    assert!(!chain.is_my_turn(1));

    for (signer, network) in [(&relay, chain.blocks[0].hash()), (&owner, [7; 32])] {
        let mut invalid = grant.clone();
        let Transaction::GrantValidator(g) = &mut invalid else {
            unreachable!()
        };
        g.signature = signer.sign(&g.signable_bytes(&network)).unwrap().to_bytes();
        let block = next_block(&chain, &owner, vec![invalid]);
        let mut history = chain.blocks.clone();
        history.push(block.clone());
        assert!(chain.receive_block(block).is_err());
        assert!(follower(&chain).sync_chain(history).is_err());
        assert_eq!(chain.consensus.validators(), &[0]);
    }
    let mut replica = follower(&chain);
    replica.sync_chain(chain.blocks.clone()).unwrap();
    replica
        .receive_block(chain.produce_block(&owner, 0).unwrap())
        .unwrap();
    assert_eq!(replica.consensus.validators(), &[0, 1]);
    assert!(chain.add_transaction(grant.clone()).is_err());
    assert!(chain
        .receive_block(next_block(&chain, &owner, vec![grant]))
        .is_err());
    chain
        .add_transaction(registration(&relay, OnionNode::new_hybrid(1).unwrap(), 2))
        .unwrap();
    replica
        .receive_block(chain.produce_block(&owner, 0).unwrap())
        .unwrap();
    assert!(replica.is_my_turn(1));
    assert!(chain.produce_block(&owner, 1).is_err());
    replica
        .receive_block(chain.produce_block(&relay, 1).unwrap())
        .unwrap();
    assert_eq!(replica.tip_hash(), chain.tip_hash());
}

#[test]
fn policy_requires_the_genesis_signer_and_binds_every_field() {
    use quantum_hybrid_onion::blockchain::{PolicyUpdate, ThreatLevel};
    let key = HybridSigningKey::generate().unwrap();
    let other = HybridSigningKey::generate().unwrap();
    let mut chain = Blockchain::new(&key, 0).unwrap();
    let genesis = chain.blocks[0].clone();
    let update = PolicyUpdate::issue(&genesis, 0, ThreatLevel::High, &key).unwrap();
    let mut changed = update.clone();
    changed.sequence += 1;
    assert!(chain
        .add_transaction(Transaction::PolicyUpdate(changed))
        .is_err());
    changed = update.clone();
    changed.level = ThreatLevel::Low;
    assert!(chain
        .add_transaction(Transaction::PolicyUpdate(changed))
        .is_err());
    changed = update.clone();
    changed.timestamp += 1;
    assert!(chain
        .add_transaction(Transaction::PolicyUpdate(changed))
        .is_err());
    let mut different = genesis.clone();
    different.header.timestamp += 1;
    for unauthorized in [
        PolicyUpdate::issue(&different, 0, ThreatLevel::High, &key).unwrap(),
        PolicyUpdate::issue(&genesis, 0, ThreatLevel::High, &other).unwrap(),
    ] {
        assert!(chain
            .add_transaction(Transaction::PolicyUpdate(unauthorized.clone()))
            .is_err());
        let mut block = Block::new(
            1,
            genesis.hash(),
            vec![Transaction::PolicyUpdate(unauthorized)],
            1,
            0,
            &key.verifying_key(),
        );
        block.sign(&key).unwrap();
        assert!(chain.receive_block(block.clone()).is_err());
        assert!(chain.sync_chain(vec![genesis.clone(), block]).is_err());
        assert_eq!(chain.state.policy_sequence, 0);
    }
    assert!(PolicyUpdate::issue(&genesis, u64::MAX, ThreatLevel::Low, &key).is_err());
    chain
        .add_transaction(Transaction::PolicyUpdate(update.clone()))
        .unwrap();
    assert!(chain
        .add_transaction(Transaction::PolicyUpdate(update))
        .is_err());
    chain.produce_block(&key, 0).unwrap();
    assert_eq!(chain.state.threat_level, ThreatLevel::High);
}
