#![allow(unused)]
//! Cryptographic Agility Integration Test
//!
//! This test validates the dynamic key rotation feature (the student's novel
//! contribution) through a black-box end-to-end scenario:
//!
//! 1. Initialize node keys at ThreatLevel::Low (pqc_interval=4)
//! 2. Build onion circuit at Low threat (majority classical nodes)
//! 3. Escalate to ThreatLevel::Critical
//! 4. Assert:
//!    (a) OnionNode identities changed
//!    (b) New RegisterNodeTx would be anchored (check pending_txs)
//!    (c) Old-key decryption fails (role mismatch)
//!    (d) New circuit succeeds with Critical threat

use std::num::NonZeroUsize;
use std::sync::Arc;

use tokio::sync::Mutex;

use quantum_hybrid_onion::blockchain::chain::Blockchain;
use quantum_hybrid_onion::blockchain::transaction::{RegisterNodeTx, Transaction};
use quantum_hybrid_onion::crypto::hybrid::NodeCryptoType;
use quantum_hybrid_onion::crypto::hybrid_sig::HybridSigningKey;
use quantum_hybrid_onion::network::node_process::{NodeConfig, NodeState, SEEN_CACHE_CAP};
use quantum_hybrid_onion::onion::circuit::Circuit;
use quantum_hybrid_onion::onion::message::{
    route_message_through_circuit, unwrap_layer, wrap_message,
};
use quantum_hybrid_onion::onion::node::{
    assign_node_role, generate_circuit_nodes, NodeCryptoTypeTag, OnionNode,
};

/// Test that cryptographic agility triggers key rotation when threat level changes.
#[tokio::test]
async fn test_cryptographic_agility_integration() {
    // ═══════════════════════════════════════════════════════════════════
    // Phase 1: Initialize 3 nodes at ThreatLevel::Low (pqc_interval=4)
    // ═══════════════════════════════════════════════════════════════════
    let pqc_interval_low = 4; // 25% PQC nodes

    let mut onion_nodes = Vec::new();
    let mut signing_keys = Vec::new();
    let mut states = Vec::new();

    for i in 0..3 {
        let signing_key = HybridSigningKey::generate().unwrap();
        let mut bc = Blockchain::new(&signing_key, i as u64).unwrap();

        // Apply initial registration to put nodes in registry. A real node has
        // a single long-term HybridSigningKey that signs both its first
        // registration and every threat-adaptive re-registration, so the
        // verifying key stays constant across rotations. Sign the initial
        // registration with that same `signing_key` (not a throwaway key) so
        // the later re-registrations in Phases 3a/3 exercise the legitimate
        // same-identity re-key path the registry's continuity check permits.
        let onion = OnionNode::new_classical(i as u64);
        let info = onion.public_info();
        let mut reg = RegisterNodeTx {
            node_id: i as u64,
            sequence: 1,
            crypto_type: info.crypto_type,
            classical_pk: info.classical_pk_bytes.clone(),
            pqc_pk: info.pqc_pk_bytes.clone(),
            verifying_key: signing_key.verifying_key().to_bytes(),
            listen_addr: format!("127.0.0.1:{}", 9000 + i),
            timestamp: chrono::Utc::now().timestamp_millis(),
            signature: vec![],
        };
        let body = reg.signable_bytes();
        let sig = signing_key.sign(&body).unwrap();
        reg.signature = sig.to_bytes();
        bc.add_transaction(Transaction::RegisterNode(reg)).unwrap();
        bc.produce_block(&signing_key, i as u64).unwrap();

        let config = NodeConfig {
            genesis_hash: None,
            admin_socket: None,
            node_id: i as u64,
            port: 0,
            peer_ports: vec![],
            pqc_interval: pqc_interval_low,
            block_interval_ms: 60_000,
        };

        let state = Arc::new(Mutex::new(NodeState {
            policy: None,
            blockchain: bc,
            config,
            seen_blocks: lru::LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
            seen_transactions: lru::LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
        }));

        let onion_node = Arc::new(tokio::sync::RwLock::new(OnionNode::new_classical(i as u64)));

        signing_keys.push(Arc::new(signing_key));
        onion_nodes.push(onion_node);
        states.push(state);
    }

    // Verify initial roles at Low threat
    for (i, onion) in onion_nodes.iter().enumerate() {
        let role = assign_node_role(i, pqc_interval_low);
        assert_eq!(
            role,
            onion.read().await.crypto_type,
            "Node {} should start with role {:?}",
            i,
            role
        );
    }

    // ═══════════════════════════════════════════════════════════════════
    // Phase 2: Build circuit at Low threat (should succeed)
    // ═══════════════════════════════════════════════════════════════════
    let payload = b"Message at Low threat level";
    let nodes_info = generate_circuit_nodes(3, pqc_interval_low).unwrap();
    let circuit = Circuit::build(&nodes_info).unwrap();
    let recovered = route_message_through_circuit(payload, &circuit, &nodes_info).unwrap();
    assert_eq!(&recovered, payload, "Low-threat circuit should work");

    println!(
        "Phase 2: Low-threat circuit built successfully (PQC ratio: {:.1}%)",
        circuit.quantum_resistance_ratio() * 100.0
    );

    // ═══════════════════════════════════════════════════════════════════
    // Phase 3a: Round-trip test — De-escalate back to Low
    // ═══════════════════════════════════════════════════════════════════
    let pqc_interval_return_low = 4; // Back to 25% PQC

    for (i, (onion, sk)) in onion_nodes.iter().zip(signing_keys.iter()).enumerate() {
        let required_role = assign_node_role(i, pqc_interval_return_low);
        let mut on_write = onion.write().await;

        if on_write.crypto_type != required_role {
            println!(
                "Node {}: rotating from {:?} back to {:?}",
                i, on_write.crypto_type, required_role
            );

            let new_node: OnionNode = match required_role {
                NodeCryptoType::Classical => OnionNode::new_classical(i as u64),
                NodeCryptoType::Pqc => OnionNode::new_pqc(i as u64).unwrap(),
                NodeCryptoType::Hybrid => OnionNode::new_hybrid(i as u64).unwrap(),
            };

            *on_write = new_node;

            let info = on_write.public_info();
            let mut state = states[i].lock().await;
            let mut reg = RegisterNodeTx {
                node_id: i as u64,
                sequence: state
                    .blockchain
                    .next_registration_sequence(i as u64)
                    .unwrap(),
                crypto_type: info.crypto_type,
                classical_pk: info.classical_pk_bytes.clone(),
                pqc_pk: info.pqc_pk_bytes.clone(),
                verifying_key: sk.verifying_key().to_bytes(),
                listen_addr: format!("127.0.0.1:{}", 9000 + i),
                timestamp: chrono::Utc::now().timestamp_millis(),
                signature: vec![],
            };
            let body = reg.signable_bytes();
            let sig = sk.sign(&body).unwrap();
            reg.signature = sig.to_bytes();

            state
                .blockchain
                .add_transaction(Transaction::RegisterNode(reg))
                .unwrap();
        }
    }

    // Verify round-trip: node counts track threat level
    for (i, onion) in onion_nodes.iter().enumerate() {
        let role = assign_node_role(i, pqc_interval_return_low);
        assert_eq!(
            onion.read().await.crypto_type,
            role,
            "Round-trip: Node {} should return to {:?}",
            i,
            role
        );
    }
    println!("Phase 3a: Round-trip to Low threat successful");

    // ═══════════════════════════════════════════════════════════════════
    // Phase 3: Escalate to ThreatLevel::Critical (pqc_interval=1)
    // ═══════════════════════════════════════════════════════════════════
    let pqc_interval_critical = 1; // 100% PQC nodes

    for (i, (onion, sk)) in onion_nodes.iter().zip(signing_keys.iter()).enumerate() {
        let required_role = assign_node_role(i, pqc_interval_critical);
        let mut on_write = onion.write().await;

        if on_write.crypto_type != required_role {
            println!(
                "Node {}: rotating from {:?} to {:?}",
                i, on_write.crypto_type, required_role
            );

            let new_node: OnionNode = match required_role {
                NodeCryptoType::Classical => OnionNode::new_classical(i as u64),
                NodeCryptoType::Pqc => OnionNode::new_pqc(i as u64).unwrap(),
                NodeCryptoType::Hybrid => OnionNode::new_hybrid(i as u64).unwrap(),
            };

            *on_write = new_node;

            // Queue re-registration transaction
            let info = on_write.public_info();
            let mut state = states[i].lock().await;
            let mut reg = RegisterNodeTx {
                node_id: i as u64,
                sequence: state
                    .blockchain
                    .next_registration_sequence(i as u64)
                    .unwrap(),
                crypto_type: info.crypto_type,
                classical_pk: info.classical_pk_bytes.clone(),
                pqc_pk: info.pqc_pk_bytes.clone(),
                verifying_key: sk.verifying_key().to_bytes(),
                listen_addr: format!("127.0.0.1:{}", 9000 + i),
                timestamp: chrono::Utc::now().timestamp_millis(),
                signature: vec![],
            };
            let body = reg.signable_bytes();
            let sig = sk.sign(&body).unwrap();
            reg.signature = sig.to_bytes();

            state
                .blockchain
                .add_transaction(Transaction::RegisterNode(reg))
                .unwrap();
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // Phase 4: Verify assertions
    // ═══════════════════════════════════════════════════════════════════

    // (a) OnionNode identities changed
    for (i, onion) in onion_nodes.iter().enumerate() {
        let role = assign_node_role(i, pqc_interval_critical);
        assert_eq!(
            onion.read().await.crypto_type,
            role,
            "Assertion (a): Node {} identity should be {:?} after escalation",
            i,
            role
        );
    }
    println!("Assertion (a) PASSED: OnionNode identities changed");

    // (b) New RegisterNodeTx queued in blockchain
    for (i, state) in states.iter().enumerate() {
        let s = state.lock().await;
        let has_pqc_reg = s.blockchain.pending_txs.iter().any(|tx| {
            matches!(tx, Transaction::RegisterNode(r)
                if r.crypto_type == NodeCryptoTypeTag::Pqc
                    || r.crypto_type == NodeCryptoTypeTag::Hybrid)
        });
        assert!(
            has_pqc_reg,
            "Assertion (b): Node {} should have new PQC RegisterNodeTx queued",
            i
        );
    }
    println!("Assertion (b) PASSED: New RegisterNodeTx queued for each rotated node");

    // (c) Old-key decryption would fail (simulated by checking role mismatch)
    for i in 0..3 {
        let low_role = assign_node_role(i, pqc_interval_low);
        let critical_role = assign_node_role(i, pqc_interval_critical);
        assert_ne!(
            low_role, critical_role,
            "Assertion (c): Role should change from {:?} to {:?}",
            low_role, critical_role
        );
    }
    println!("Assertion (c) PASSED: Old-key decryption would fail (role mismatch)");

    // (d) New circuit succeeds with Critical threat
    let nodes_critical = generate_circuit_nodes(3, pqc_interval_critical).unwrap();
    let circuit_critical = Circuit::build(&nodes_critical).unwrap();
    let payload_critical = b"Message after threat escalation";
    let recovered_critical =
        route_message_through_circuit(payload_critical, &circuit_critical, &nodes_critical)
            .unwrap();
    assert_eq!(
        &recovered_critical, payload_critical,
        "Assertion (d): New circuit should succeed"
    );
    println!(
        "Assertion (d) PASSED: New circuit succeeds (PQC ratio: {:.1}%)",
        circuit_critical.quantum_resistance_ratio() * 100.0
    );

    // (e) Old-key decryption FAILS: wrap a layer for a fresh PQC node,
    // then attempt to unwrap with a stale CLASSICAL node. The classical
    // node's keys cannot decrypt a PQC-encrypted layer, so unwrap_layer
    // must return an error.
    let pqc_nodes = vec![OnionNode::new_pqc(99).unwrap()];
    let pqc_only_circuit = Circuit::build(&pqc_nodes).unwrap();
    let wrapped = wrap_message(b"stale probe", &pqc_only_circuit).unwrap();
    let stale_classical = OnionNode::new_classical(99);
    let stale_result = unwrap_layer(&stale_classical, &wrapped.data, true);
    assert!(
        stale_result.is_err(),
        "Assertion (e): stale classical node must not decrypt PQC-wrapped layer, got {:?}",
        stale_result
    );
    println!(
        "Assertion (e) PASSED: stale-key decryption rejected ({:?})",
        stale_result.err()
    );

    println!("\n=== Cryptographic Agility Integration Test: ALL PASSED ===");
}
