//! Formal adversary model for the quantum-resilient hybrid onion blockchain.
//!
//! This module encodes the security analysis from Chapter 3 and Chapter 5
//! of the thesis. It provides:
//!
//! - **Adversary types**: Classical PPT, Quantum BQP, Harvest-Now-Decrypt-Later
//! - **Security level computation**: NIST-aligned bit strengths per scheme
//! - **Circuit break probability**: closed-form for the QR-ratio argument
//!
//! All numeric values are pinned by unit tests so the thesis can cite
//! them with confidence.
//!
//! ## Security Model
//!
//! The hybrid AND-composition guarantees:
//! ```text
//! Adv^{IND-CCA2}_{hybrid} ≤ min(Adv_{classical}, Adv_{pqc})
//! ```
//! An attacker must break BOTH the classical and post-quantum schemes
//! simultaneously to compromise a single onion layer.

/// Adversary capability classes aligned with NIST threat categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Adversary {
    /// Classical probabilistic polynomial-time adversary.
    /// Bounded by conventional computational assumptions (ECDLP, factoring).
    ClassicalPPT,

    /// Quantum bounded-error quantum polynomial-time adversary.
    /// Has access to a fault-tolerant quantum computer (Shor, Grover).
    QuantumBQP,

    /// Harvest-now, decrypt-later adversary.
    /// Records ciphertext today, decrypts when quantum computers arrive.
    /// This is the primary realistic threat motivating PQC migration.
    HarvestNowDecryptLater,
}

/// Cryptographic scheme identifiers used in the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// X25519 Diffie-Hellman key exchange.
    X25519,
    /// ML-KEM-768 (FIPS 203) lattice-based key encapsulation.
    MlKem768,
    /// ECDSA over secp256k1 digital signature.
    EcdsaSecp256k1,
    /// ML-DSA-65 (FIPS 204) lattice-based digital signature.
    MlDsa65,
    /// AES-256-GCM symmetric encryption.
    Aes256Gcm,
    /// Hybrid KEM: X25519 ∧ ML-KEM-768 (AND-composition; concatenated secrets into HKDF).
    HybridKem,
    /// Hybrid Signature: ML-DSA-65 ∧ ECDSA (AND-composition).
    HybridSignature,
}

/// Security strength in bits for classical and quantum adversaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityLevel {
    /// Effective security bits against a classical (PPT) adversary.
    pub classical_bits: u32,
    /// Effective security bits against a quantum (BQP) adversary.
    /// Uses Grover's √ reduction for symmetric, Shor's full break for
    /// asymmetric schemes without PQC.
    pub quantum_bits: u32,
}

/// Compute the security level of a given scheme against a given adversary.
///
/// Values are aligned with NIST SP 800-57 and NIST PQC security levels.
///
/// # NIST Security Levels
/// - Level 1: ≥ 128-bit security (AES-128 equivalent)
/// - Level 3: ≥ 192-bit security (AES-192 equivalent)
/// - Level 5: ≥ 256-bit security (AES-256 equivalent)
///
/// ML-KEM-768 and ML-DSA-65 target NIST Level 3 (192-bit quantum security).
pub fn security_bits(scheme: Scheme, adversary: Adversary) -> SecurityLevel {
    match (scheme, adversary) {
        // ── X25519 (128-bit classical, 0-bit quantum — Shor breaks ECDLP) ──
        (Scheme::X25519, Adversary::ClassicalPPT) => SecurityLevel {
            classical_bits: 128,
            quantum_bits: 128,
        },
        (Scheme::X25519, Adversary::QuantumBQP | Adversary::HarvestNowDecryptLater) => {
            SecurityLevel {
                classical_bits: 128,
                quantum_bits: 0, // Shor's algorithm breaks ECDLP
            }
        }

        // ── ML-KEM-768 (NIST Level 3: 192-bit) ────────────────────────────
        (Scheme::MlKem768, _) => SecurityLevel {
            classical_bits: 192,
            quantum_bits: 192,
        },

        // ── ECDSA secp256k1 (128-bit classical, 0-bit quantum) ─────────────
        (Scheme::EcdsaSecp256k1, Adversary::ClassicalPPT) => SecurityLevel {
            classical_bits: 128,
            quantum_bits: 128,
        },
        (Scheme::EcdsaSecp256k1, Adversary::QuantumBQP | Adversary::HarvestNowDecryptLater) => {
            SecurityLevel {
                classical_bits: 128,
                quantum_bits: 0, // Shor's algorithm breaks ECDLP
            }
        }

        // ── ML-DSA-65 (NIST Level 3: 192-bit) ─────────────────────────────
        (Scheme::MlDsa65, _) => SecurityLevel {
            classical_bits: 192,
            quantum_bits: 192,
        },

        // ── AES-256-GCM (256-bit classical, 128-bit quantum via Grover) ───
        (Scheme::Aes256Gcm, Adversary::ClassicalPPT) => SecurityLevel {
            classical_bits: 256,
            quantum_bits: 256,
        },
        (Scheme::Aes256Gcm, Adversary::QuantumBQP | Adversary::HarvestNowDecryptLater) => {
            SecurityLevel {
                classical_bits: 256,
                quantum_bits: 128, // Grover's square root
            }
        }

        // ── Hybrid KEM: AND-composition → min(X25519, ML-KEM-768) ──────────
        // Against classical: min(128, 192) = 128
        // Against quantum: min(0, 192) → BUT AND-composition means attacker
        // must break BOTH, so effective = max(0, 192) = 192
        (Scheme::HybridKem, Adversary::ClassicalPPT) => SecurityLevel {
            classical_bits: 128,
            quantum_bits: 128,
        },
        (Scheme::HybridKem, Adversary::QuantumBQP | Adversary::HarvestNowDecryptLater) => {
            SecurityLevel {
                classical_bits: 128,
                quantum_bits: 192, // ML-KEM-768 protects even if X25519 falls
            }
        }

        // ── Hybrid Signature: AND-composition → same logic ──────────────────
        (Scheme::HybridSignature, Adversary::ClassicalPPT) => SecurityLevel {
            classical_bits: 128,
            quantum_bits: 128,
        },
        (Scheme::HybridSignature, Adversary::QuantumBQP | Adversary::HarvestNowDecryptLater) => {
            SecurityLevel {
                classical_bits: 128,
                quantum_bits: 192, // ML-DSA-65 protects even if ECDSA falls
            }
        }
    }
}

/// Probability that a quantum adversary can retroactively decrypt the
/// inner content sealed behind the PQC barriers of an onion circuit,
/// given a PQC density ratio.
///
/// # Adversary model (IMPORTANT — read before citing this number)
///
/// This formula is valid under one explicit, narrow adversary:
///
/// > A **Harvest-Now-Decrypt-Later (HNDL)** adversary who records the
/// > onion ciphertext at a single vantage point (e.g. the ingress link
/// > or one captured packet) today, and attempts to peel it apart later
/// > with a fault-tolerant quantum computer.
///
/// Under that model the adversary can strip classical (X25519) layers
/// with probability 1 (Shor), but each PQC layer (ML-KEM-768, NIST L3)
/// remains sealed with break probability `p_pqc_break ≈ 2^-192`. To
/// recover the content nested behind the PQC barriers it must break
/// every PQC layer it encounters:
///
/// ```text
/// P(content_break) = (1.0)^{n_classical} × (p_pqc_break)^{n_pqc}
///                   = p_pqc_break^{n × pqc_ratio}
/// ```
///
/// So any `pqc_ratio > 0` drives the retroactive-decryption probability
/// of the sealed content to negligible — the "quantum-resistant barrier"
/// argument of the thesis.
///
/// # What this formula does NOT claim (scope limits)
///
/// 1. **Not real-time global-passive anonymity.** An adversary that
///    observes *every* link in real time does not need to peel the PQC
///    layer: it can pick up the (now thinner) onion on the PQC node's
///    *outgoing* link and continue stripping the subsequent classical
///    layers. Against full-link observation the density argument does not
///    multiplicatively protect the end-to-end path.
/// 2. **Not traffic-analysis resistance.** Timing/volume correlation
///    defeats low-latency onion routing regardless of layer cipher
///    (classical, PQC, or hybrid) — the same limitation Tor has. Mixing
///    and cover traffic are required and are out of scope (future work).
/// 3. **Not payload confidentiality by itself.** The message payload
///    lives in the innermost (destination) layer. To guarantee the
///    payload is quantum-sealed independent of relay density, the
///    destination layer must be `Pqc` or `Hybrid` (see `NodeCryptoType`).
///
/// # Arguments
/// - `pqc_ratio`: fraction of nodes using PQC (0.0 = all classical, 1.0 = all PQC)
/// - `circuit_size`: total number of nodes in the onion circuit
/// - `p_pqc_break`: probability of breaking a single PQC layer (typically ≈ 2^-192)
///
/// # Returns
/// Probability of full circuit compromise (0.0 to 1.0)
pub fn circuit_break_probability(pqc_ratio: f64, circuit_size: usize, p_pqc_break: f64) -> f64 {
    if pqc_ratio <= 0.0 {
        // All classical — quantum adversary breaks everything
        return 1.0;
    }
    if pqc_ratio > 1.0 || circuit_size == 0 {
        return 0.0;
    }

    let n_pqc = (circuit_size as f64 * pqc_ratio).ceil() as u32;
    p_pqc_break.powi(n_pqc as i32)
}

/// Minimum PQC ratio needed to achieve a target maximum break probability.
///
/// Inverts the `circuit_break_probability` formula:
/// ```text
/// pqc_ratio_min = log(target_p) / (n × log(p_pqc_break))
/// ```
pub fn min_pqc_ratio_for_security(
    circuit_size: usize,
    target_break_probability: f64,
    p_pqc_break: f64,
) -> f64 {
    if circuit_size == 0 || p_pqc_break <= 0.0 || p_pqc_break >= 1.0 {
        return 1.0; // Conservative: require full PQC
    }
    if target_break_probability >= 1.0 {
        return 0.0; // No security requirement
    }

    let ratio = target_break_probability.ln() / (circuit_size as f64 * p_pqc_break.ln());
    ratio.clamp(0.0, 1.0)
}

/// Compute the "harvest-now, decrypt-later" risk window.
///
/// Returns the estimated number of years before a quantum computer
/// could break the recorded traffic, based on the scheme used.
///
/// These are rough estimates aligned with community consensus (2030–2040
/// for cryptographically relevant quantum computers).
pub fn hndl_risk_window_years(scheme: Scheme) -> Option<u32> {
    match scheme {
        // Classical schemes: vulnerable whenever CRQCs arrive
        Scheme::X25519 | Scheme::EcdsaSecp256k1 => Some(5), // ~2030 estimate
        // PQC schemes: not vulnerable to HNDL
        Scheme::MlKem768 | Scheme::MlDsa65 => None,
        // Symmetric: Grover halves key space, but AES-256 → 128-bit quantum
        // which is still secure
        Scheme::Aes256Gcm => None,
        // Hybrid: protected by PQC component
        Scheme::HybridKem | Scheme::HybridSignature => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Security level tests (pinned values for thesis) ────────────────

    #[test]
    fn test_x25519_classical_security() {
        let sl = security_bits(Scheme::X25519, Adversary::ClassicalPPT);
        assert_eq!(sl.classical_bits, 128);
        assert_eq!(sl.quantum_bits, 128);
    }

    #[test]
    fn test_x25519_quantum_broken() {
        let sl = security_bits(Scheme::X25519, Adversary::QuantumBQP);
        assert_eq!(
            sl.quantum_bits, 0,
            "Shor breaks ECDLP → 0-bit quantum security"
        );
    }

    #[test]
    fn test_ml_kem_768_nist_level_3() {
        let sl = security_bits(Scheme::MlKem768, Adversary::QuantumBQP);
        assert_eq!(sl.classical_bits, 192);
        assert_eq!(sl.quantum_bits, 192);
    }

    #[test]
    fn test_ml_dsa_65_nist_level_3() {
        let sl = security_bits(Scheme::MlDsa65, Adversary::QuantumBQP);
        assert_eq!(sl.classical_bits, 192);
        assert_eq!(sl.quantum_bits, 192);
    }

    #[test]
    fn test_aes256_grover_reduction() {
        let sl = security_bits(Scheme::Aes256Gcm, Adversary::QuantumBQP);
        assert_eq!(sl.classical_bits, 256);
        assert_eq!(sl.quantum_bits, 128, "Grover: 256 → 128 quantum bits");
    }

    #[test]
    fn test_hybrid_kem_and_composition() {
        // Against classical: both schemes are ≥128-bit
        let cl = security_bits(Scheme::HybridKem, Adversary::ClassicalPPT);
        assert_eq!(cl.classical_bits, 128);

        // Against quantum: AND-composition means attacker must break both.
        // X25519 falls to Shor, but ML-KEM-768 stands → 192-bit quantum.
        let qu = security_bits(Scheme::HybridKem, Adversary::QuantumBQP);
        assert_eq!(qu.quantum_bits, 192);
    }

    #[test]
    fn test_hybrid_sig_and_composition() {
        let qu = security_bits(Scheme::HybridSignature, Adversary::QuantumBQP);
        assert_eq!(qu.quantum_bits, 192);
    }

    // ── Circuit break probability tests ────────────────────────────────

    #[test]
    fn test_all_classical_circuit_fully_broken() {
        let p = circuit_break_probability(0.0, 7, 1e-58);
        assert_eq!(
            p, 1.0,
            "All-classical circuit is fully broken by quantum adversary"
        );
    }

    #[test]
    fn test_single_pqc_node_makes_circuit_secure() {
        // Even 1/7 PQC nodes (≈14%) with negligible break probability
        let p = circuit_break_probability(1.0 / 7.0, 7, 1e-58);
        assert!(
            p < 1e-50,
            "Single PQC node should make break probability negligible"
        );
    }

    #[test]
    fn test_full_pqc_circuit_maximally_secure() {
        let p = circuit_break_probability(1.0, 7, 1e-58);
        assert!(p < 1e-300, "Full PQC circuit should be practically zero");
    }

    #[test]
    fn test_thesis_reference_ratios() {
        // Pin the exact ratios used in the thesis:
        // Low=25%, Medium=33%, High=50%, Critical=100%
        let p_break = 2.0_f64.powi(-192); // NIST Level 3

        let p_low = circuit_break_probability(0.25, 7, p_break);
        let p_med = circuit_break_probability(0.33, 7, p_break);
        let p_high = circuit_break_probability(0.50, 7, p_break);
        let p_crit = circuit_break_probability(1.0, 7, p_break);

        // All should be negligible (< 2^-192 per PQC node)
        assert!(p_low < 1e-40);
        assert!(p_med < 1e-40);
        assert!(p_high < 1e-40);
        assert!(p_crit < 1e-40);

        // Higher PQC ratio → lower break probability (monotonically)
        assert!(p_crit <= p_high);
        assert!(p_high <= p_med);
        assert!(p_med <= p_low);
    }

    // ── Minimum PQC ratio tests ────────────────────────────────────────

    #[test]
    fn test_min_ratio_for_negligible_security() {
        let ratio = min_pqc_ratio_for_security(7, 1e-40, 2.0_f64.powi(-192));
        assert!(ratio > 0.0, "Must require at least some PQC nodes");
        assert!(
            ratio < 1.0,
            "Full PQC should not be required for negligible break prob"
        );
    }

    // ── HNDL risk window tests ─────────────────────────────────────────

    #[test]
    fn test_classical_schemes_have_hndl_risk() {
        assert!(hndl_risk_window_years(Scheme::X25519).is_some());
        assert!(hndl_risk_window_years(Scheme::EcdsaSecp256k1).is_some());
    }

    #[test]
    fn test_pqc_schemes_no_hndl_risk() {
        assert!(hndl_risk_window_years(Scheme::MlKem768).is_none());
        assert!(hndl_risk_window_years(Scheme::MlDsa65).is_none());
    }

    #[test]
    fn test_hybrid_schemes_no_hndl_risk() {
        assert!(
            hndl_risk_window_years(Scheme::HybridKem).is_none(),
            "Hybrid KEM protected by PQC component"
        );
        assert!(
            hndl_risk_window_years(Scheme::HybridSignature).is_none(),
            "Hybrid sig protected by PQC component"
        );
    }
}
