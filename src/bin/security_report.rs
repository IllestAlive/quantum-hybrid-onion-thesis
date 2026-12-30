use quantum_hybrid_onion::security::adversary_model::{
    circuit_break_probability, min_pqc_ratio_for_security, security_bits, Adversary, Scheme,
};

fn main() {
    println!("╔══════════════════════════════════════════════════╗");
    println!("║  SECURITY ANALYSIS REPORT                      ║");
    println!("╠══════════════════════════════════════════════════╣");

    println!("\n▶ Security Bits Table (NIST-aligned)");
    println!("┌─────────────────┬────────────┬────────────┐");
    println!("│ Scheme          │ Classical  │ Quantum    │");
    println!("├─────────────────┼────────────┼────────────┤");

    let schemes = [
        (Scheme::X25519, "X25519"),
        (Scheme::MlKem768, "ML-KEM-768"),
        (Scheme::EcdsaSecp256k1, "ECDSA secp256k1"),
        (Scheme::MlDsa65, "ML-DSA-65"),
        (Scheme::Aes256Gcm, "AES-256-GCM"),
        (Scheme::HybridKem, "Hybrid-KEM"),
        (Scheme::HybridSignature, "Hybrid-Sig"),
    ];

    for (scheme, name) in &schemes {
        let sl = security_bits(*scheme, Adversary::QuantumBQP);
        println!(
            "│ {:15} │ {:>10} │ {:>10} │",
            name, sl.classical_bits, sl.quantum_bits
        );
    }
    println!("└─────────────────┴────────────┴────────────┘");

    println!("\n▶ Circuit Break Probability (7-node circuit, NIST Level 3)");
    println!("┌─────────────┬────────────┬────────────┬────────────┐");
    println!("│ PQC Ratio   │ p=2^-64    │ p=2^-128   │ p=2^-192   │");
    println!("├─────────────┼────────────┼────────────┼────────────┤");

    let p_break_values = [2.0_f64.powi(-64), 2.0_f64.powi(-128), 2.0_f64.powi(-192)];
    let ratios = [0.0, 0.25, 0.33, 0.50, 1.0];

    for ratio in &ratios {
        let mut row = format!(
            "│ {:11} │",
            match ratio {
                0.0 => "0% (all)",
                0.25 => "25%",
                0.33 => "33%",
                0.50 => "50%",
                1.0 => "100% (all)",
                _ => "???",
            }
        );

        for p_break in &p_break_values {
            let p = circuit_break_probability(*ratio, 7, *p_break);
            let prob_str = if p < 1e-40 {
                "~0".to_string()
            } else if p < 1.0 {
                format!("{:.0e}", p)
            } else {
                "1.0".to_string()
            };
            row.push_str(&format!(" {:>12} │", prob_str));
        }
        println!("{}", row);
    }
    println!("└─────────────┴────────────┴────────────┴────────────┘");

    println!("\n▶ Minimum PQC Ratio for Security Targets");
    println!("┌─────────────────────┬────────────┬────────────┐");
    println!("│ Target Break Prob   │ 7 nodes    │ 10 nodes   │");
    println!("├─────────────────────┼────────────┼────────────┤");

    let targets = [1e-20, 1e-40, 1e-60];
    let p_break = 2.0_f64.powi(-192);

    for target in &targets {
        let r7 = min_pqc_ratio_for_security(7, *target, p_break);
        let r10 = min_pqc_ratio_for_security(10, *target, p_break);
        println!(
            "│ {:19} │ {:>10.1}% │ {:>10.1}% │",
            format!("2^{:.0}", target.log10().abs()),
            r7 * 100.0,
            r10 * 100.0
        );
    }
    println!("└─────────────────────┴────────────┴────────────┘");

    println!("\n▶ Key Size Comparison (bytes)");
    println!("┌─────────────────┬────────────┬────────────┐");
    println!("│ Scheme          │ Public Key │ Signature  │");
    println!("├─────────────────┼────────────┼────────────┤");

    println!("│ {:15} │ {:>10} │ {:>10} │", "X25519", 32, "N/A (KEM)");
    println!("│ {:15} │ {:>10} │ {:>10} │", "ML-KEM-768", 1184, "KEM");
    println!("│ {:15} │ {:>10} │ {:>10} │", "ECDSA secp256k1", 33, "64");
    println!("│ {:15} │ {:>10} │ {:>10} │", "ML-DSA-65", 32, "2420");
    println!(
        "│ {:15} │ {:>10} │ {:>10} │",
        "Hybrid-KEM",
        32 + 1184,
        "KEM"
    );
    println!(
        "│ {:15} │ {:>10} │ {:>10} │",
        "Hybrid-Sig",
        33 + 32,
        64 + 2420
    );
    println!("└─────────────────┴────────────┴────────────┘");

    println!("\n══════════════════════════════════════════════════");
    println!("  ✅ Security analysis complete!");
    println!("══════════════════════════════════════════════════");
}
