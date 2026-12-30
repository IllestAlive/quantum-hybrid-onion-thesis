//! Integration tests for the full onion routing pipeline.

use quantum_hybrid_onion::onion::circuit::Circuit;
use quantum_hybrid_onion::onion::message::{route_message_through_circuit, wrap_message};
use quantum_hybrid_onion::onion::node::generate_circuit_nodes;

/// Test the canonical 7-node circuit from the thesis architecture diagram:
/// N1[CL] → N2[CL] → N3[PQ] → N4[CL] → N5[CL] → N6[PQ] → N7[CL]
#[test]
fn test_thesis_reference_circuit() {
    let nodes = generate_circuit_nodes(7, 3).unwrap();
    let circuit = Circuit::build(&nodes).unwrap();

    // Verify the expected node assignment
    assert_eq!(
        circuit.pqc_node_count(),
        2,
        "Should have 2 PQC nodes (positions 2, 5)"
    );
    assert!(
        (circuit.quantum_resistance_ratio() - 2.0 / 7.0).abs() < 0.01,
        "QR ratio should be ~28.6%"
    );

    let messages = vec![
        b"Simple test".to_vec(),
        b"Quantum-resilient blockchain messaging through hybrid onion layers!".to_vec(),
        vec![0xFF; 1024], // Binary payload
        vec![0x00; 1],    // Minimal payload
        vec![0xAB; 4096], // Larger payload
    ];

    for msg in &messages {
        let recovered =
            route_message_through_circuit(msg, &circuit, &nodes).expect("Routing should succeed");
        assert_eq!(&recovered, msg, "Message must survive the roundtrip");
    }
}

/// Test various circuit sizes to ensure scalability.
#[test]
fn test_variable_circuit_sizes() {
    let payload = b"Scalability test payload";

    for size in [1, 2, 3, 5, 7, 9, 12] {
        let nodes = generate_circuit_nodes(size, 3).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        let recovered = route_message_through_circuit(payload, &circuit, &nodes)
            .unwrap_or_else(|e| panic!("Failed for {}-node circuit: {}", size, e));

        assert_eq!(
            recovered.as_slice(),
            payload,
            "Failed for {}-node circuit",
            size
        );
    }
}

/// Test all PQC density configurations from the thesis evaluation plan.
#[test]
fn test_pqc_density_configurations() {
    let payload = b"PQC density sweep";

    // Every 2nd, 3rd, 4th, and no PQC
    for interval in [0, 2, 3, 4] {
        let nodes = generate_circuit_nodes(7, interval).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        let recovered = route_message_through_circuit(payload, &circuit, &nodes)
            .unwrap_or_else(|e| panic!("Failed for interval={}: {}", interval, e));

        assert_eq!(recovered.as_slice(), payload);
    }
}

/// Measure and report packet size overhead for the thesis.
#[test]
fn test_packet_size_overhead_report() {
    let payload_sizes = [64, 128, 256, 512, 1024, 4096];
    let circuit_sizes = [3, 5, 7, 9];

    println!("\n=== Packet Size Overhead Report ===");
    println!(
        "{:<10} {:<8} {:<12} {:<10}",
        "Payload", "Nodes", "Onion Size", "Overhead"
    );
    println!("{}", "─".repeat(42));

    for &psize in &payload_sizes {
        for &csize in &circuit_sizes {
            let payload = vec![0u8; psize];
            let nodes = generate_circuit_nodes(csize, 3).unwrap();
            let circuit = Circuit::build(&nodes).unwrap();

            let onion = wrap_message(&payload, &circuit).unwrap();

            println!(
                "{:<10} {:<8} {:<12} {:<10.1}x",
                psize,
                csize,
                onion.data.len(),
                onion.data.len() as f64 / psize as f64
            );
        }
    }
    println!();
}
