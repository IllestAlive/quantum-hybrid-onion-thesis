//! Criterion benchmarks for the blockchain layer.
//!
//! Run with: `cargo bench --bench blockchain_benchmarks`
//!
//! Benchmark groups (Chapter 5 data):
//! 1. Block creation + signing         (1 / 10 / 50 / 100 txs)
//! 2. Block validation                 (hybrid sig + merkle root + prev_hash)
//! 3. Merkle tree operations           (1 / 10 / 100 / 1000 leaves)
//! 4. Transaction throughput           (txs / second through full pipeline)
//! 5. End-to-end message               (wrap → route → unwrap in-mem)
//! 6. Agility re-key                   (time from SetThreatLevel to new PQC identity)

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};

use quantum_hybrid_onion::blockchain::chain::Blockchain;
use quantum_hybrid_onion::blockchain::merkle::MerkleTree;
use quantum_hybrid_onion::blockchain::transaction::{RegisterNodeTx, Transaction};
use quantum_hybrid_onion::crypto::hybrid::NodeCryptoType;
use quantum_hybrid_onion::crypto::hybrid_sig::HybridSigningKey;
use quantum_hybrid_onion::onion::circuit::Circuit;
use quantum_hybrid_onion::onion::message::route_message_through_circuit;
use quantum_hybrid_onion::onion::node::{assign_node_role, generate_circuit_nodes, OnionNode};

// ── helpers ────────────────────────────────────────────────────────────────

/// Build a chain with `n` dummy RegisterNode transactions in the mempool,
/// ready to be packed into a block.
fn chain_with_pending_txs(n: usize) -> (Blockchain, HybridSigningKey) {
    let sk = HybridSigningKey::generate().unwrap();
    let mut bc = Blockchain::new(&sk, 0).unwrap();

    for i in 1..=n {
        let node_sk = HybridSigningKey::generate().unwrap();
        let vk = node_sk.verifying_key();
        let onion = OnionNode::new_classical(i as u64);
        let info = onion.public_info();
        let mut reg = RegisterNodeTx {
            node_id: i as u64,
            sequence: 1,
            crypto_type: info.crypto_type,
            classical_pk: info.classical_pk_bytes.clone(),
            pqc_pk: info.pqc_pk_bytes.clone(),
            verifying_key: vk.to_bytes(),
            listen_addr: format!("127.0.0.1:{}", 9000 + i),
            timestamp: chrono::Utc::now().timestamp_millis(),
            signature: vec![],
        };
        let body = reg.signable_bytes();
        let sig = node_sk.sign(&body).unwrap();
        reg.signature = sig.to_bytes();
        bc.add_transaction(Transaction::RegisterNode(reg)).unwrap();
    }
    (bc, sk)
}

// ── bench groups ───────────────────────────────────────────────────────────

fn bench_block_creation(c: &mut Criterion) {
    let mut group = c.benchmark_group("block_creation");

    for &tx_count in &[1, 10, 50, 100] {
        group.bench_with_input(
            BenchmarkId::new("create_sign", tx_count),
            &tx_count,
            |b, &n| {
                b.iter_batched(
                    || chain_with_pending_txs(n),
                    |(mut bc, sk)| {
                        black_box(bc.produce_block(&sk, 0).unwrap());
                    },
                    criterion::BatchSize::SmallInput,
                );
            },
        );
    }

    group.finish();
}

fn bench_block_validation(c: &mut Criterion) {
    let mut group = c.benchmark_group("block_validation");

    for &tx_count in &[1, 10, 50, 100] {
        // Pre-produce a signed block for each tx_count
        let (mut bc, sk) = chain_with_pending_txs(tx_count);
        let block = bc.produce_block(&sk, 0).unwrap();

        group.bench_with_input(
            BenchmarkId::new("verify_full", tx_count),
            &tx_count,
            |b, _| {
                b.iter(|| {
                    let blk = block.clone();
                    black_box(blk.verify_signature()).unwrap();
                    black_box(blk.verify_merkle_root());
                });
            },
        );
    }

    group.finish();
}

fn bench_merkle_tree(c: &mut Criterion) {
    let mut group = c.benchmark_group("merkle_tree");

    for &leaf_count in &[1, 10, 100, 1000] {
        // Generate deterministic leaf hashes
        let hashes: Vec<[u8; 32]> = (0..leaf_count)
            .map(|i: usize| {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(i.to_le_bytes());
                h.finalize().into()
            })
            .collect();

        group.bench_with_input(
            BenchmarkId::new("build", leaf_count),
            &leaf_count,
            |b, _| {
                b.iter(|| {
                    black_box(MerkleTree::from_tx_hashes(&hashes));
                });
            },
        );

        let tree = MerkleTree::from_tx_hashes(&hashes);
        let root = tree.root();
        let proof = tree.proof(0).unwrap();

        group.bench_with_input(
            BenchmarkId::new("proof_gen", leaf_count),
            &leaf_count,
            |b, _| {
                b.iter(|| {
                    black_box(tree.proof(0));
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("proof_verify", leaf_count),
            &leaf_count,
            |b, _| {
                b.iter(|| {
                    black_box(proof.verify(hashes[0], root));
                });
            },
        );
    }

    group.finish();
}

fn bench_tx_throughput(c: &mut Criterion) {
    let mut group = c.benchmark_group("tx_throughput");

    group.bench_function("register_produce_cycle", |b| {
        b.iter_batched(
            || {
                let sk = HybridSigningKey::generate().unwrap();
                let bc = Blockchain::new(&sk, 0).unwrap();
                (bc, sk)
            },
            |(mut bc, sk)| {
                // Register 10 nodes, then produce a block — measure throughput
                for i in 1..=10 {
                    let node_sk = HybridSigningKey::generate().unwrap();
                    let onion = OnionNode::new_classical(i);
                    let info = onion.public_info();
                    let mut reg = RegisterNodeTx {
                        node_id: i,
                        sequence: 1,
                        crypto_type: info.crypto_type,
                        classical_pk: info.classical_pk_bytes.clone(),
                        pqc_pk: info.pqc_pk_bytes.clone(),
                        verifying_key: node_sk.verifying_key().to_bytes(),
                        listen_addr: format!("127.0.0.1:{}", 9000 + i),
                        timestamp: chrono::Utc::now().timestamp_millis(),
                        signature: vec![],
                    };
                    let body = reg.signable_bytes();
                    let sig = node_sk.sign(&body).unwrap();
                    reg.signature = sig.to_bytes();
                    bc.add_transaction(Transaction::RegisterNode(reg)).unwrap();
                }
                black_box(bc.produce_block(&sk, 0).unwrap());
            },
            criterion::BatchSize::SmallInput,
        );
    });

    group.finish();
}

fn bench_e2e_message(c: &mut Criterion) {
    let mut group = c.benchmark_group("e2e_message");
    let payload = b"Hello quantum-resilient world!";

    for &num_nodes in &[3, 5, 7, 9] {
        // Pre-generate circuit nodes
        let nodes = generate_circuit_nodes(num_nodes, 3).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        group.bench_with_input(
            BenchmarkId::new("wrap_route_unwrap", num_nodes),
            &num_nodes,
            |b, _| {
                b.iter(|| {
                    black_box(route_message_through_circuit(payload, &circuit, &nodes).unwrap());
                });
            },
        );
    }

    group.finish();
}

fn bench_agility_rekey(c: &mut Criterion) {
    let mut group = c.benchmark_group("agility_rekey");

    group.bench_function("classical_to_pqc", |b| {
        b.iter(|| {
            // Simulate: node starts classical, detects role mismatch, generates PQC keys
            let _classical = OnionNode::new_classical(0);
            let new_role = assign_node_role(0, 1); // Critical = all PQC
            assert_eq!(new_role, NodeCryptoType::Pqc);
            let pqc_node = black_box(OnionNode::new_pqc(0).unwrap());
            // Build a new RegisterNodeTx
            let sk = HybridSigningKey::generate().unwrap();
            let info = pqc_node.public_info();
            let mut reg = RegisterNodeTx {
                node_id: 0,
                sequence: 1,
                crypto_type: info.crypto_type,
                classical_pk: info.classical_pk_bytes.clone(),
                pqc_pk: info.pqc_pk_bytes.clone(),
                verifying_key: sk.verifying_key().to_bytes(),
                listen_addr: "127.0.0.1:8000".into(),
                timestamp: chrono::Utc::now().timestamp_millis(),
                signature: vec![],
            };
            let body = reg.signable_bytes();
            let sig = sk.sign(&body).unwrap();
            reg.signature = sig.to_bytes();
            black_box(Transaction::RegisterNode(reg));
        });
    });

    group.bench_function("pqc_to_classical", |b| {
        b.iter(|| {
            let _pqc = OnionNode::new_pqc(0).unwrap();
            let classical_node = black_box(OnionNode::new_classical(0));
            let sk = HybridSigningKey::generate().unwrap();
            let info = classical_node.public_info();
            let mut reg = RegisterNodeTx {
                node_id: 0,
                sequence: 1,
                crypto_type: info.crypto_type,
                classical_pk: info.classical_pk_bytes.clone(),
                pqc_pk: info.pqc_pk_bytes.clone(),
                verifying_key: sk.verifying_key().to_bytes(),
                listen_addr: "127.0.0.1:8000".into(),
                timestamp: chrono::Utc::now().timestamp_millis(),
                signature: vec![],
            };
            let body = reg.signable_bytes();
            let sig = sk.sign(&body).unwrap();
            reg.signature = sig.to_bytes();
            black_box(Transaction::RegisterNode(reg));
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_block_creation,
    bench_block_validation,
    bench_merkle_tree,
    bench_tx_throughput,
    bench_e2e_message,
    bench_agility_rekey,
);
criterion_main!(benches);
