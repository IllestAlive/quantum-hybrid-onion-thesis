//! Criterion benchmarks for crypto primitives and onion routing.
//!
//! Run with: `cargo bench`
//!
//! These benchmarks measure the performance metrics needed for
//! the thesis evaluation (Chapter 5):
//! - ML-KEM-768 keygen / encaps / decaps latency
//! - X25519 DH + AES-256-GCM encrypt / decrypt latency
//! - Onion wrap / route latency per circuit size
//! - Packet size overhead analysis

use criterion::{black_box, criterion_group, criterion_main, Criterion, BenchmarkId};

use quantum_hybrid_onion::crypto::classical::{
    aes_decrypt, aes_encrypt, ephemeral_key_exchange, ClassicalKeyPair,
};
use quantum_hybrid_onion::crypto::hybrid::{encrypt_classical, encrypt_pqc, encrypt_hybrid};
use quantum_hybrid_onion::crypto::hybrid_sig::{hybrid_verify, HybridSigningKey};
use quantum_hybrid_onion::crypto::pqc::{PqcKeyPair, PqcLevel};
use quantum_hybrid_onion::crypto::signatures::{
    ecdsa_verify, pqc_verify, EcdsaSigningKey, PqcSigningKey,
};
use quantum_hybrid_onion::onion::circuit::Circuit;
use quantum_hybrid_onion::onion::message::{route_message_through_circuit, wrap_message};
use quantum_hybrid_onion::onion::node::{
    generate_all_hybrid_nodes, generate_circuit_nodes, generate_circuit_nodes_exit_hardened,
};
use quantum_hybrid_onion::DEFAULT_PQC_INTERVAL;

use oqs::sig::{Algorithm as SigAlg, Sig};

fn bench_pqc_operations(c: &mut Criterion) {
    let mut group = c.benchmark_group("pqc_ml_kem_768");

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(PqcKeyPair::generate().unwrap());
        })
    });

    let kp = PqcKeyPair::generate().unwrap();
    let pk = kp.public_key();

    group.bench_function("encapsulate", |b| {
        b.iter(|| {
            black_box(PqcKeyPair::encapsulate_with_public_key(&pk).unwrap());
        })
    });

    let encaps = PqcKeyPair::encapsulate_with_public_key(&pk).unwrap();

    group.bench_function("decapsulate", |b| {
        b.iter(|| {
            black_box(kp.decapsulate(&encaps.ciphertext).unwrap());
        })
    });

    group.finish();
}

fn bench_pqc_ml_kem_1024(c: &mut Criterion) {
    // NIST Level-5 KEM capability benchmark (ML-KEM-1024). The live protocol
    // path uses Level-3 (ML-KEM-768); this measures the Level-5 upgrade option.
    let mut group = c.benchmark_group("pqc_ml_kem_1024");

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(PqcKeyPair::generate_with_level(PqcLevel::MlKem1024).unwrap());
        })
    });

    let kp = PqcKeyPair::generate_with_level(PqcLevel::MlKem1024).unwrap();

    group.bench_function("encapsulate", |b| {
        b.iter(|| {
            black_box(kp.encapsulate().unwrap());
        })
    });

    let encaps = kp.encapsulate().unwrap();

    group.bench_function("decapsulate", |b| {
        b.iter(|| {
            black_box(kp.decapsulate(&encaps.ciphertext).unwrap());
        })
    });

    group.finish();
}

fn bench_pqc_ml_dsa_87(c: &mut Criterion) {
    // NIST Level-5 signature capability benchmark (ML-DSA-87) via liboqs directly;
    // the live ledger path signs with Level-3 (ML-DSA-65).
    oqs::init();
    let sig = Sig::new(SigAlg::MlDsa87).expect("ML-DSA-87 should be available");
    let message = vec![0u8; 256];

    let mut group = c.benchmark_group("pqc_ml_dsa_87");

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(sig.keypair().unwrap());
        })
    });

    let (pk, sk) = sig.keypair().unwrap();

    group.bench_function("sign_256B", |b| {
        b.iter(|| {
            black_box(sig.sign(&message, &sk).unwrap());
        })
    });

    let signature = sig.sign(&message, &sk).unwrap();

    group.bench_function("verify_256B", |b| {
        b.iter(|| {
            black_box(sig.verify(&message, &signature, &pk).unwrap());
        })
    });

    group.finish();
}

fn bench_classical_operations(c: &mut Criterion) {
    let mut group = c.benchmark_group("classical_x25519_aes");

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(ClassicalKeyPair::generate());
        })
    });

    let kp = ClassicalKeyPair::generate();
    let pk = kp.public_key();

    group.bench_function("ephemeral_dh", |b| {
        b.iter(|| {
            black_box(ephemeral_key_exchange(&pk).unwrap());
        })
    });

    let key = [0x42u8; 32];
    let plaintext = vec![0u8; 256];

    group.bench_function("aes_encrypt_256B", |b| {
        b.iter(|| {
            black_box(aes_encrypt(&key, &plaintext).unwrap());
        })
    });

    let encrypted = aes_encrypt(&key, &plaintext).unwrap();

    group.bench_function("aes_decrypt_256B", |b| {
        b.iter(|| {
            black_box(aes_decrypt(&key, &encrypted).unwrap());
        })
    });

    group.finish();
}

fn bench_hybrid_layer_encryption(c: &mut Criterion) {
    let mut group = c.benchmark_group("hybrid_layer_encrypt");
    let payload = vec![0u8; 256];

    // Classical layer
    let classical_kp = ClassicalKeyPair::generate();
    let classical_pk = classical_kp.public_key();

    group.bench_function("classical_layer", |b| {
        b.iter(|| {
            black_box(encrypt_classical(&classical_pk, &payload).unwrap());
        })
    });

    // PQC layer
    let pqc_kp = PqcKeyPair::generate().unwrap();
    let pqc_pk = pqc_kp.public_key();

    group.bench_function("pqc_layer", |b| {
        b.iter(|| {
            black_box(encrypt_pqc(&pqc_pk, &payload).unwrap());
        })
    });

    // Hybrid layer
    group.bench_function("hybrid_layer", |b| {
        b.iter(|| {
            black_box(
                encrypt_hybrid(&classical_pk, &pqc_pk, &payload).unwrap(),
            );
        })
    });

    group.finish();
}

fn bench_onion_routing(c: &mut Criterion) {
    let mut group = c.benchmark_group("onion_routing");
    let payload = vec![0u8; 256];

    for &num_nodes in &[3, 5, 7, 9] {
        let nodes = generate_circuit_nodes(num_nodes, DEFAULT_PQC_INTERVAL).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        group.bench_with_input(
            BenchmarkId::new("wrap", num_nodes),
            &num_nodes,
            |b, _| {
                b.iter(|| {
                    black_box(wrap_message(&payload, &circuit).unwrap());
                })
            },
        );

        group.bench_with_input(
            BenchmarkId::new("full_route", num_nodes),
            &num_nodes,
            |b, _| {
                b.iter(|| {
                    black_box(
                        route_message_through_circuit(&payload, &circuit, &nodes)
                            .unwrap(),
                    );
                })
            },
        );
    }

    group.finish();
}

fn bench_pqc_density_comparison(c: &mut Criterion) {
    let mut group = c.benchmark_group("pqc_density");
    let payload = vec![0u8; 256];
    let num_nodes = 7;

    for &interval in &[0, 4, 3, 2] {
        let label = match interval {
            0 => "all_classical".to_string(),
            _ => format!("every_{}", interval),
        };

        let nodes = generate_circuit_nodes(num_nodes, interval).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        group.bench_with_input(
            BenchmarkId::new("route_7nodes", &label),
            &label,
            |b, _| {
                b.iter(|| {
                    black_box(
                        route_message_through_circuit(&payload, &circuit, &nodes)
                            .unwrap(),
                    );
                })
            },
        );
    }

    // Exit-hardened profile (selective density, interval 3, exit forced PQC).
    let hardened = generate_circuit_nodes_exit_hardened(num_nodes, 3).unwrap();
    let hardened_circuit = Circuit::build(&hardened).unwrap();
    group.bench_with_input(
        BenchmarkId::new("route_7nodes", "exit_hardened"),
        &"exit_hardened",
        |b, _| {
            b.iter(|| {
                black_box(
                    route_message_through_circuit(&payload, &hardened_circuit, &hardened)
                        .unwrap(),
                );
            })
        },
    );

    // Defense-grade profile (every hop hybrid).
    let defense = generate_all_hybrid_nodes(num_nodes).unwrap();
    let defense_circuit = Circuit::build(&defense).unwrap();
    group.bench_with_input(
        BenchmarkId::new("route_7nodes", "defense_grade"),
        &"defense_grade",
        |b, _| {
            b.iter(|| {
                black_box(
                    route_message_through_circuit(&payload, &defense_circuit, &defense)
                        .unwrap(),
                );
            })
        },
    );

    group.finish();
}

fn bench_pqc_signature(c: &mut Criterion) {
    let mut group = c.benchmark_group("pqc_ml_dsa_65");
    let message = vec![0u8; 256];

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(PqcSigningKey::generate().unwrap());
        })
    });

    let kp = PqcSigningKey::generate().unwrap();
    let vk = kp.verifying_key();

    group.bench_function("sign_256B", |b| {
        b.iter(|| {
            black_box(kp.sign(&message).unwrap());
        })
    });

    let signature = kp.sign(&message).unwrap();

    group.bench_function("verify_256B", |b| {
        b.iter(|| {
            black_box(pqc_verify(&message, &signature, &vk).unwrap());
        })
    });

    group.finish();
}

fn bench_ecdsa_signature(c: &mut Criterion) {
    let mut group = c.benchmark_group("ecdsa_secp256k1");
    let message = vec![0u8; 256];

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(EcdsaSigningKey::generate());
        })
    });

    let kp = EcdsaSigningKey::generate();
    let vk = kp.verifying_key();

    group.bench_function("sign_256B", |b| {
        b.iter(|| {
            black_box(kp.sign(&message).unwrap());
        })
    });

    let signature = kp.sign(&message).unwrap();

    group.bench_function("verify_256B", |b| {
        b.iter(|| {
            black_box(ecdsa_verify(&message, &signature, &vk).unwrap());
        })
    });

    group.finish();
}

fn bench_hybrid_signature(c: &mut Criterion) {
    let mut group = c.benchmark_group("hybrid_signature");
    let message = vec![0u8; 256];

    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(HybridSigningKey::generate().unwrap());
        })
    });

    let kp = HybridSigningKey::generate().unwrap();
    let vk = kp.verifying_key();

    group.bench_function("sign_256B", |b| {
        b.iter(|| {
            black_box(kp.sign(&message).unwrap());
        })
    });

    let sig = kp.sign(&message).unwrap();

    group.bench_function("verify_256B", |b| {
        b.iter(|| {
            black_box(hybrid_verify(&message, &sig, &vk).unwrap());
        })
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_pqc_operations,
    bench_pqc_ml_kem_1024,
    bench_classical_operations,
    bench_hybrid_layer_encryption,
    bench_onion_routing,
    bench_pqc_density_comparison,
    bench_pqc_signature,
    bench_pqc_ml_dsa_87,
    bench_ecdsa_signature,
    bench_hybrid_signature,
);
criterion_main!(benches);
