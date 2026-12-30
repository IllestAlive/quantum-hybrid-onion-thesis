//! Quantum Hybrid Onion — CLI Demo & Benchmarking Tool
//!
//! Run with: `cargo run -- --help`

use std::time::Instant;

use clap::Parser;

use quantum_hybrid_onion::crypto::pqc;
use quantum_hybrid_onion::network::node_process::{run_with_storage, NodeConfig, Persistence};
use quantum_hybrid_onion::onion::circuit::Circuit;
use quantum_hybrid_onion::onion::message::{route_message_through_circuit, wrap_message};
use quantum_hybrid_onion::onion::node::{
    generate_all_hybrid_nodes, generate_circuit_nodes, generate_circuit_nodes_exit_hardened,
};
use quantum_hybrid_onion::DEFAULT_PQC_INTERVAL;

fn parse_pin(input: &str) -> Result<[u8; 32], String> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(input, &mut bytes)
        .map_err(|_| "Expected a 64-digit hexadecimal SHA-256 fingerprint".to_string())?;
    Ok(bytes)
}

#[derive(clap::Args)]
struct DiskOptions {
    /// Private directory for the encrypted identity and SQLite ledger
    #[arg(long)]
    data_dir: Option<std::path::PathBuf>,
    /// Create a new identity in an empty directory. Never overwrite an existing node.
    #[arg(long, requires = "data_dir")]
    init: bool,
    /// Read one line from a pipe instead of prompting on the terminal
    #[arg(long, requires = "data_dir")]
    passphrase_stdin: bool,
}

impl DiskOptions {
    fn unlock(self) -> std::io::Result<Option<Persistence>> {
        use std::io::IsTerminal;
        let Some(directory) = self.data_dir else {
            return Ok(None);
        };
        let password = if self.passphrase_stdin {
            if std::io::stdin().is_terminal() {
                return Err(std::io::Error::other(
                    "Use the hidden password prompt on a terminal",
                ));
            }
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            while line.ends_with(['\r', '\n']) {
                line.pop();
            }
            line
        } else {
            rpassword::prompt_password("Node passphrase: ")?
        };
        if password.is_empty() {
            return Err(std::io::Error::other("A non-empty passphrase is required"));
        }
        if self.init
            && !self.passphrase_stdin
            && *zeroize::Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?)
                != password
        {
            return Err(std::io::Error::other("Passphrases differ"));
        }
        Ok(Some(Persistence {
            directory,
            init: self.init,
            password: password.into(),
        }))
    }
}

#[derive(Parser)]
#[command(name = "quantum-hybrid-onion")]
#[command(about = "Quantum-resilient hybrid onion routing PoC")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Subcommand)]
enum Commands {
    /// Print ML-KEM-768 parameter info
    Params,

    /// Run a full onion routing demo
    Demo {
        /// Number of nodes in the circuit
        #[arg(short, long, default_value_t = 7)]
        nodes: usize,

        /// PQC node interval (every Nth node is PQC). Ignored when
        /// `--profile defense-grade` is set.
        #[arg(short, long, default_value_t = DEFAULT_PQC_INTERVAL)]
        pqc_interval: usize,

        /// Routing profile: "standard" (selective PQC density) or
        /// "defense-grade" (every hop Hybrid: X25519 + ML-KEM-768).
        #[arg(long, default_value = "standard")]
        profile: String,

        /// Message to send through the circuit
        #[arg(short, long, default_value = "Hello, quantum-resilient world!")]
        message: String,
    },

    /// Run a blockchain node
    Node {
        #[command(flatten)]
        disk: DiskOptions,
        /// SHA-256 fingerprint printed locally by the seed (required when joining a new network)
        #[arg(long, value_parser = parse_pin)]
        genesis_hash: Option<[u8; 32]>,
        /// Opt into local administration on node 0, inside a private directory
        #[arg(long)]
        admin_socket: Option<std::path::PathBuf>,
        /// Unique node ID
        #[arg(long)]
        node_id: u64,

        /// TCP port to listen on
        #[arg(long, default_value_t = 8000)]
        port: u16,

        /// Comma-separated ports of peer nodes
        #[arg(long, default_value = "")]
        peers: String,

        /// PQC node interval (every Nth node is PQC)
        #[arg(long, default_value_t = DEFAULT_PQC_INTERVAL)]
        pqc_interval: usize,

        /// Block production interval in milliseconds
        #[arg(long, default_value_t = 5000)]
        block_interval: u64,
    },

    /// Send an onion-routed message through the running network
    Send {
        #[arg(long, value_parser = parse_pin)]
        genesis_hash: [u8; 32],
        /// Bootstrap node address (host:port)
        #[arg(long, default_value = "127.0.0.1:9000")]
        connect: String,

        /// Message to route
        #[arg(short, long, default_value = "Hello quantum world")]
        message: String,

        /// Maximum circuit length
        #[arg(long, default_value_t = 7)]
        max_nodes: usize,
    },

    /// Run performance benchmarks
    Bench {
        /// Number of iterations
        #[arg(short, long, default_value_t = 100)]
        iterations: usize,

        /// Circuit sizes to test (comma-separated)
        #[arg(short, long, default_value = "3,5,7,9")]
        sizes: String,

        /// PQC intervals to test (comma-separated)
        #[arg(long, default_value = "2,3,4,0")]
        intervals: String,
    },

    /// Render local dashboard
    Dashboard {
        #[arg(long, value_parser = parse_pin)]
        genesis_hash: [u8; 32],
        #[arg(long, default_value = "127.0.0.1:8000")]
        connect: String,
    },

    /// Verify an anchored circuit using Merkle proofs
    VerifyCircuit {
        #[arg(long, value_parser = parse_pin)]
        genesis_hash: [u8; 32],
        #[arg(long, default_value = "127.0.0.1:8000")]
        connect: String,

        /// Transaction hash to verify (hex)
        #[arg(long)]
        tx_hash: String,
    },

    /// Authorize a registered relay's signing key for PoA
    #[cfg(unix)]
    GrantValidator {
        #[arg(long)]
        admin_socket: std::path::PathBuf,
        #[arg(long)]
        node_id: u64,
        /// SHA-256 fingerprint from the relay's local console
        #[arg(long, value_parser = parse_pin)]
        key_hash: [u8; 32],
    },

    /// Set the dynamic threat level
    #[cfg(unix)]
    SetThreatLevel {
        #[arg(long)]
        admin_socket: std::path::PathBuf,

        /// "low", "medium", "high", "critical"
        #[arg(long)]
        level: String,
    },
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Params => cmd_params(),
        Commands::Demo {
            nodes,
            pqc_interval,
            profile,
            message,
        } => cmd_demo(nodes, pqc_interval, &profile, &message),
        Commands::Node {
            disk,
            genesis_hash,
            admin_socket,
            node_id,
            port,
            peers,
            pqc_interval,
            block_interval,
        } => {
            let peer_ports = peers
                .split(',')
                .filter(|p| !p.trim().is_empty())
                .map(|p| p.trim().parse::<u16>())
                .collect::<Result<Vec<_>, _>>()
                .unwrap_or_else(|err| {
                    eprintln!("Invalid peer port: {err}");
                    std::process::exit(2)
                });
            cmd_node(
                NodeConfig {
                    genesis_hash,
                    admin_socket,
                    node_id,
                    port,
                    peer_ports,
                    pqc_interval,
                    block_interval_ms: block_interval,
                },
                disk,
            );
        }
        Commands::Send {
            genesis_hash,
            connect,
            message,
            max_nodes,
        } => cmd_send(&connect, &message, max_nodes, genesis_hash),
        Commands::Bench {
            iterations,
            sizes,
            intervals,
        } => cmd_bench(iterations, &sizes, &intervals),
        Commands::Dashboard {
            connect,
            genesis_hash,
        } => cmd_dashboard(&connect, genesis_hash),
        Commands::VerifyCircuit {
            connect,
            tx_hash,
            genesis_hash,
        } => cmd_verify_circuit(&connect, &tx_hash, genesis_hash),
        #[cfg(unix)]
        Commands::GrantValidator {
            admin_socket,
            node_id,
            key_hash,
        } => {
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            match rt.block_on(quantum_hybrid_onion::network::admin::grant_validator(
                &admin_socket,
                node_id,
                key_hash,
            )) {
                Ok(seq) => println!("Queued validator grant for node {node_id} at sequence {seq}"),
                Err(e) => {
                    eprintln!("Failed to grant validator: {e}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(unix)]
        Commands::SetThreatLevel {
            admin_socket,
            level,
        } => cmd_set_threat_level(&admin_socket, &level),
    }
}

fn cmd_params() {
    println!();
    pqc::print_parameters();
    println!();
    println!("=== X25519 Parameters ===");
    println!("  Public key size:    32 bytes");
    println!("  Secret key size:    32 bytes");
    println!("  Shared secret size: 32 bytes");
    println!();
    println!("=== AES-256-GCM Parameters ===");
    println!("  Key size:   32 bytes");
    println!("  Nonce size: 12 bytes");
    println!("  Tag size:   16 bytes");
    println!();
    println!("=== Hybrid Header Overhead ===");
    println!("  Classical layer header:  34 bytes (version + flags + ephemeral_pk)");
    println!("  PQC layer header:        1092 bytes (version + flags + ct_len + ciphertext)");
    println!("  Hybrid layer header:     1124 bytes (version + flags + ephemeral_pk + ct_len + ciphertext)");
}

fn cmd_demo(num_nodes: usize, pqc_interval: usize, profile: &str, message: &str) {
    println!("\n╔══════════════════════════════════════════════════════╗");
    println!("║   Quantum Hybrid Onion Routing — Live Demo          ║");
    println!("╚══════════════════════════════════════════════════════╝\n");

    let p = profile.to_lowercase();
    let defense_grade = matches!(
        p.as_str(),
        "defense-grade" | "defense_grade" | "defensegrade"
    );
    let exit_hardened = matches!(
        p.as_str(),
        "selective-hardened" | "exit-hardened" | "hardened"
    );

    // Generate circuit
    if defense_grade {
        println!(
            "▸ Generating {}-node DEFENSE-GRADE circuit (every hop Hybrid: X25519 + ML-KEM-768)...",
            num_nodes
        );
    } else if exit_hardened {
        println!(
            "▸ Generating {}-node EXIT-HARDENED circuit (PQC every {}th node + forced PQC exit)...",
            num_nodes, pqc_interval
        );
    } else {
        println!(
            "▸ Generating {}-node circuit (PQC every {}th node)...",
            num_nodes, pqc_interval
        );
    }
    let t0 = Instant::now();
    let nodes = if defense_grade {
        generate_all_hybrid_nodes(num_nodes).expect("Failed to generate nodes")
    } else if exit_hardened {
        generate_circuit_nodes_exit_hardened(num_nodes, pqc_interval)
            .expect("Failed to generate nodes")
    } else {
        generate_circuit_nodes(num_nodes, pqc_interval).expect("Failed to generate nodes")
    };
    let keygen_time = t0.elapsed();

    let circuit = Circuit::build(&nodes).expect("Failed to build circuit");
    println!("  Key generation: {:.2?}", keygen_time);
    println!(
        "  PQC nodes: {}/{} ({:.0}% quantum-resistant)\n",
        circuit.pqc_node_count(),
        circuit.length(),
        circuit.quantum_resistance_ratio() * 100.0
    );

    // Display circuit path
    print!("  Circuit path: ");
    for (i, info) in circuit.path.iter().enumerate() {
        let tag = match info.crypto_type {
            quantum_hybrid_onion::onion::node::NodeCryptoTypeTag::Classical => "CL",
            quantum_hybrid_onion::onion::node::NodeCryptoTypeTag::Pqc => "PQ",
            quantum_hybrid_onion::onion::node::NodeCryptoTypeTag::Hybrid => "HY",
        };
        if i > 0 {
            print!(" → ");
        }
        print!("N{}[{}]", info.id, tag);
    }
    println!("\n");

    // Wrap message
    let plaintext = message.as_bytes();
    println!("▸ Wrapping message ({} bytes)...", plaintext.len());
    let t1 = Instant::now();
    let onion = wrap_message(plaintext, &circuit).expect("Failed to wrap message");
    let wrap_time = t1.elapsed();
    println!("  Wrap time: {:.2?}", wrap_time);
    println!(
        "  Onion size: {} bytes ({:.1}x overhead)\n",
        onion.data.len(),
        onion.data.len() as f64 / plaintext.len().max(1) as f64
    );

    // Route through circuit
    println!("▸ Routing through circuit...");
    let t2 = Instant::now();
    let recovered =
        route_message_through_circuit(plaintext, &circuit, &nodes).expect("Routing failed");
    let route_time = t2.elapsed();

    println!("  Route time: {:.2?}", route_time);
    println!("  Recovered: {:?}\n", String::from_utf8_lossy(&recovered));

    // Verify
    let success = recovered == plaintext;
    if success {
        println!("✓ SUCCESS: Message recovered correctly!\n");
    } else {
        println!("✗ FAILURE: Message mismatch!\n");
    }

    // Summary
    println!("─── Summary ──────────────────────────────────────────");
    println!(
        "  Total time:    {:.2?}",
        keygen_time + wrap_time + route_time
    );
    println!("  Key generation: {:.2?}", keygen_time);
    println!("  Wrap:          {:.2?}", wrap_time);
    println!("  Route:         {:.2?}", route_time);
    println!(
        "  Overhead:      {:.1}x",
        onion.data.len() as f64 / plaintext.len().max(1) as f64
    );
    println!(
        "  QR ratio:      {:.0}%",
        circuit.quantum_resistance_ratio() * 100.0
    );
}

fn cmd_node(config: NodeConfig, disk: DiskOptions) {
    let NodeConfig {
        node_id,
        port,
        pqc_interval,
        block_interval_ms: block_interval,
        ..
    } = config;
    let options = disk.unlock().unwrap_or_else(|err| {
        eprintln!("Identity error: {err}");
        std::process::exit(2)
    });
    println!("\n╔══════════════════════════════════════════════════════╗");
    println!("║   Quantum-Resilient Blockchain Node                  ║");
    println!("╠══════════════════════════════════════════════════════╣");
    println!("║  Node ID:     {:<40}║", node_id);
    println!("║  Port:        {:<40}║", port);
    println!("║  PQC Interval:{:<40}║", pqc_interval);
    println!("║  Block Intv:  {:<37} ms ║", block_interval);
    println!("╚══════════════════════════════════════════════════════╝\n");

    let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");
    rt.block_on(async {
        if let Err(e) = run_with_storage(config, options).await {
            eprintln!("Node {} exited with error: {}", node_id, e);
            std::process::exit(1);
        }
    });
}

fn cmd_send(connect: &str, message: &str, max_nodes: usize, pin: [u8; 32]) {
    use quantum_hybrid_onion::app::MessagingClient;

    println!("\n╔══════════════════════════════════════════════════════╗");
    println!("║   Quantum Hybrid Onion — Messaging Client           ║");
    println!("╚══════════════════════════════════════════════════════╝\n");
    println!("▸ Bootstrap: {}", connect);
    println!("▸ Message  : {:?}\n", message);

    let client = MessagingClient::new(connect, pin);
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");

    match rt.block_on(client.send_message(message, max_nodes)) {
        Ok(r) => {
            println!("  Discovered nodes: {}", r.discovered_nodes);
            println!("  Circuit (ids)   : {:?}", r.circuit_ids);
            println!("  PQC nodes       : {}", r.pqc_nodes);
            println!("  Entry node      : {}", r.entry_addr);
            println!(
                "  Onion size      : {} bytes ({:.1}x overhead)",
                r.onion_bytes,
                r.onion_bytes as f64 / r.plaintext_bytes.max(1) as f64
            );
            println!("\n✓ Onion packet dispatched — watch node logs for delivery.");
        }
        Err(e) => {
            eprintln!("✗ Send failed: {}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_bench(iterations: usize, sizes_str: &str, intervals_str: &str) {
    println!("\n╔══════════════════════════════════════════════════════╗");
    println!("║   Performance Benchmarks                            ║");
    println!("╚══════════════════════════════════════════════════════╝\n");

    let sizes: Vec<usize> = sizes_str
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let intervals: Vec<usize> = intervals_str
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();

    let payload = vec![0u8; 256]; // Standard 256-byte test payload

    println!(
        "{:<8} {:<10} {:<12} {:<12} {:<12} {:<10}",
        "Nodes", "PQC Intv", "Wrap (ms)", "Route (ms)", "Size (B)", "QR %"
    );
    println!("{}", "─".repeat(66));

    for &size in &sizes {
        for &interval in &intervals {
            let nodes = generate_circuit_nodes(size, interval).expect("Failed to generate nodes");
            let circuit = Circuit::build(&nodes).unwrap();

            let mut wrap_times = Vec::with_capacity(iterations);
            let mut route_times = Vec::with_capacity(iterations);
            let mut onion_sizes = Vec::new();

            for _ in 0..iterations {
                let tw = Instant::now();
                let onion = wrap_message(&payload, &circuit).unwrap();
                wrap_times.push(tw.elapsed().as_secs_f64() * 1000.0);

                if onion_sizes.is_empty() {
                    onion_sizes.push(onion.data.len());
                }

                let tr = Instant::now();
                let _ = route_message_through_circuit(&payload, &circuit, &nodes).unwrap();
                route_times.push(tr.elapsed().as_secs_f64() * 1000.0);
            }

            let avg_wrap: f64 = wrap_times.iter().sum::<f64>() / iterations as f64;
            let avg_route: f64 = route_times.iter().sum::<f64>() / iterations as f64;
            let interval_label = if interval == 0 {
                "none".to_string()
            } else {
                format!("every {}", interval)
            };

            println!(
                "{:<8} {:<10} {:<12.3} {:<12.3} {:<12} {:<10.0}",
                size,
                interval_label,
                avg_wrap,
                avg_route,
                onion_sizes[0],
                circuit.quantum_resistance_ratio() * 100.0
            );
        }
    }

    println!(
        "\n({} iterations per configuration, 256B payload)\n",
        iterations
    );
}

fn cmd_dashboard(connect: &str, pin: [u8; 32]) {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    if let Err(e) = rt.block_on(quantum_hybrid_onion::app::dashboard::run_dashboard(
        connect, pin,
    )) {
        eprintln!("✗ Dashboard error: {}", e);
        std::process::exit(1);
    }
}

fn cmd_verify_circuit(connect: &str, tx_hash_hex: &str, pin: [u8; 32]) {
    use quantum_hybrid_onion::app::MessagingClient;
    let client = MessagingClient::new(connect, pin);
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async {
        if let Err(e) = client.verify_circuit(tx_hash_hex).await {
            eprintln!("✗ Verify error: {}", e);
            std::process::exit(1);
        }
    });
}

#[cfg(unix)]
fn cmd_set_threat_level(path: &std::path::Path, level_str: &str) {
    use quantum_hybrid_onion::blockchain::state::ThreatLevel;

    let level = match level_str.to_lowercase().as_str() {
        "low" => ThreatLevel::Low,
        "medium" => ThreatLevel::Medium,
        "high" => ThreatLevel::High,
        "critical" => ThreatLevel::Critical,
        _ => {
            eprintln!(
                "✗ Unknown threat level: {}. Use low, medium, high, or critical.",
                level_str
            );
            std::process::exit(2);
        }
    };
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    match rt.block_on(quantum_hybrid_onion::network::admin::submit(path, level)) {
        Ok(sequence) => println!("Seed queued {level:?} at policy sequence {sequence}"),
        Err(e) => {
            eprintln!("Failed to submit policy: {e}");
            std::process::exit(1);
        }
    }
}
