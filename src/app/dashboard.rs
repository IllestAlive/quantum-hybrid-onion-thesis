use tokio::net::TcpStream;
use crate::app::client::ClientError;
use crate::blockchain::state::ThreatLevel;
use crate::network::protocol::{read_message, write_message, NetMessage};

pub struct StateSnapshot {
    pub height: u64,
    pub threat_level: ThreatLevel,
    pub classical_nodes: usize,
    pub pqc_nodes: usize,
    pub hybrid_nodes: usize,
    pub total_circuits: usize,
    pub total_messages: usize,
    pub validator_count: usize,
}

pub fn render(snapshot: &StateSnapshot) -> String {
    let total_nodes = snapshot.classical_nodes + snapshot.pqc_nodes + snapshot.hybrid_nodes;
    let qr_percentage = if total_nodes > 0 {
        (snapshot.pqc_nodes + snapshot.hybrid_nodes) as f64 / total_nodes as f64 * 100.0
    } else {
        0.0
    };

    format!(
        "╔══════════════════════════════════════════════════════╗\n\
         ║  QUANTUM-RESILIENT BLOCKCHAIN — STATUS DASHBOARD     ║\n\
         ╠══════════════════════════════════════════════════════╣\n\
         ║  Chain:        Block #{:<3} | {:<24}║\n\
         ║  Nodes:        {:<3} classical, {:<3} PQC ({:>2.0}% QR)      ║\n\
         ║  Circuits:     {:<3} anchored                          ║\n\
         ║  Messages:     {:<3} routed                            ║\n\
         ║  Threat Level: {:<37} ║\n\
         ║  Signatures:   ML-DSA-65 + ECDSA (hybrid)            ║\n\
         ║  Security:     128-bit classical, 192-bit quantum    ║\n\
         ╚══════════════════════════════════════════════════════╝",
        snapshot.height,
        format!("{} validators", snapshot.validator_count),
        snapshot.classical_nodes,
        snapshot.pqc_nodes + snapshot.hybrid_nodes,
        qr_percentage,
        snapshot.total_circuits,
        snapshot.total_messages,
        format!("{} (pqc_interval={})", snapshot.threat_level.name(), snapshot.threat_level.pqc_interval())
    )
}

/// Queries the target node's macro state and prints an ASCII dashboard.
pub async fn run_dashboard(connect_addr: &str) -> Result<(), ClientError> {
    let mut stream = TcpStream::connect(connect_addr).await?;
    write_message(&mut stream, &NetMessage::QueryState).await?;

    let response = read_message(&mut stream).await?;

    if let Some(NetMessage::StateResponse {
        height,
        threat_level,
        classical_nodes,
        pqc_nodes,
        hybrid_nodes,
        total_circuits,
        total_messages,
        validator_count,
    }) = response
    {
        let snapshot = StateSnapshot {
            height,
            threat_level,
            classical_nodes,
            pqc_nodes,
            hybrid_nodes,
            total_circuits,
            total_messages,
            validator_count,
        };
        println!("{}", render(&snapshot));
    } else {
        println!("Error: Received unexpected response from node.");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_medium_threat() {
        let snapshot = StateSnapshot {
            height: 42,
            threat_level: ThreatLevel::Medium,
            classical_nodes: 3,
            pqc_nodes: 1,
            hybrid_nodes: 1,
            total_circuits: 5,
            total_messages: 10,
            validator_count: 3,
        };

        let output = render(&snapshot);
        assert!(output.contains("Block #42"));
        assert!(output.contains("MEDIUM"));
        assert!(output.contains("pqc_interval=3"));
    }

    #[test]
    fn test_render_critical_threat() {
        let snapshot = StateSnapshot {
            height: 100,
            threat_level: ThreatLevel::Critical,
            classical_nodes: 0,
            pqc_nodes: 3,
            hybrid_nodes: 0,
            total_circuits: 2,
            total_messages: 5,
            validator_count: 3,
        };

        let output = render(&snapshot);
        assert!(output.contains("CRITICAL"));
        assert!(output.contains("pqc_interval=1"));
    }

    #[test]
    fn test_render_zero_nodes() {
        let snapshot = StateSnapshot {
            height: 0,
            threat_level: ThreatLevel::Low,
            classical_nodes: 0,
            pqc_nodes: 0,
            hybrid_nodes: 0,
            total_circuits: 0,
            total_messages: 0,
            validator_count: 0,
        };

        let output = render(&snapshot);
        assert!(output.contains("0% QR"));
    }
}
