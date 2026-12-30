//! Onion circuit construction and path management.
//!
//! A circuit is an ordered sequence of nodes through which messages
//! are routed. The circuit builder (sender) selects nodes, assigns
//! crypto roles, and pre-computes the onion-layered encryption.

use crate::error::OnionResult;
use crate::onion::node::{NodePublicInfo, OnionNode};
use crate::onion::MAX_CIRCUIT_LENGTH;

/// A constructed onion circuit: an ordered path of nodes.
///
/// The circuit holds references to node public info for encryption
/// and maintains the route order.
pub struct Circuit {
    /// Ordered list of nodes in the circuit (entry → exit)
    pub path: Vec<NodePublicInfo>,
}

impl Circuit {
    /// Build a circuit from a set of nodes.
    ///
    /// The nodes are used in the order provided. The first node is
    /// the entry (closest to sender), the last is the exit (closest
    /// to destination).
    pub fn build(nodes: &[OnionNode]) -> OnionResult<Self> {
        if nodes.is_empty() {
            return Err(crate::error::OnionError::InvalidCircuit(
                "Circuit must have at least one node".into(),
            ));
        }

        if nodes.len() > MAX_CIRCUIT_LENGTH {
            return Err(crate::error::OnionError::InvalidCircuit(format!(
                "Circuit length {} exceeds maximum {}",
                nodes.len(),
                MAX_CIRCUIT_LENGTH
            )));
        }

        let path: Vec<NodePublicInfo> =
            nodes.iter().map(|n| n.public_info()).collect();

        log::info!(
            "Built circuit with {} nodes: [{}]",
            path.len(),
            path.iter()
                .map(|n| format!("N{}({:?})", n.id, n.crypto_type))
                .collect::<Vec<_>>()
                .join(" → ")
        );

        Ok(Self { path })
    }

    /// Number of nodes in the circuit.
    pub fn length(&self) -> usize {
        self.path.len()
    }

    /// Count how many nodes are PQC-enabled.
    pub fn pqc_node_count(&self) -> usize {
        use crate::onion::node::NodeCryptoTypeTag;
        self.path
            .iter()
            .filter(|n| {
                n.crypto_type == NodeCryptoTypeTag::Pqc
                    || n.crypto_type == NodeCryptoTypeTag::Hybrid
            })
            .count()
    }

    /// Calculate the quantum resistance ratio (for thesis metrics).
    pub fn quantum_resistance_ratio(&self) -> f64 {
        self.pqc_node_count() as f64 / self.length() as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onion::node::generate_circuit_nodes;
    use crate::DEFAULT_PQC_INTERVAL;

    #[test]
    fn test_build_circuit() {
        let nodes = generate_circuit_nodes(7, DEFAULT_PQC_INTERVAL).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        assert_eq!(circuit.length(), 7);
        assert_eq!(circuit.pqc_node_count(), 2); // nodes 2 and 5
    }

    #[test]
    fn test_quantum_resistance_ratio() {
        let nodes = generate_circuit_nodes(7, DEFAULT_PQC_INTERVAL).unwrap();
        let circuit = Circuit::build(&nodes).unwrap();

        let ratio = circuit.quantum_resistance_ratio();
        assert!((ratio - 2.0 / 7.0).abs() < 0.01);
    }

    #[test]
    fn test_empty_circuit_rejected() {
        let nodes: Vec<OnionNode> = vec![];
        let result = Circuit::build(&nodes);
        assert!(result.is_err());
    }
}
