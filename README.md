# Quantum Resilient Hybrid Onion Layered Blockchain Application

[![Rust CI](https://github.com/IllestAlive/quantum-hybrid-onion-thesis/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/IllestAlive/quantum-hybrid-onion-thesis/actions/workflows/ci.yml)

**[Veysel Güzelsöz](https://github.com/IllestAlive)** · Master's thesis · 2026<br>
MSc in Applied Computer Science · Computer Engineering specialisation<br>
Wrocław University of Science and Technology · Supervised by Prof. Michał Kędziora

I designed and implemented a permissioned blockchain and a multi-process onion routing network from the ground up in Rust. **The blockchain serves as the network's key directory.** When a relay changes its encryption keys, it signs a new registration with its existing identity. Once the update enters a block, senders can use the new keys to build routes.

![A relay registers its keys on the ledger. The sender reads the registry and builds a seven-layer onion. Nodes three and six use ML-KEM-768. Each TCP node removes one layer until the exit recovers the message.](figures/circuit.png)

[Run the prototype](#run-the-prototype) · [Architecture](#architecture) · [Live reconfiguration](#live-reconfiguration) · [Exit placement](#exit-placement) · [Network measurements](#network-measurements) · [Security model](#security-model) · [Citation](#citation) · [Copyright](COPYRIGHT.md)

## Research question

How much does it cost to introduce post-quantum protection into an onion network, and **where along the route does that protection matter most?**

Consider the last link in the diagram. By the time a packet reaches it, the first six nodes have removed their layers. An observer recording only that link sees a packet protected by the exit's layer alone. The two earlier post-quantum layers are already gone.

In the [seven-hop comparison](#exit-placement), changing just the exit brought post-quantum protection to that last link. The measured cost was **40.4% more bytes** in the demo packet and **12.6% more processing time** in the routing benchmark.

## Architecture

### From a signed registration to a delivered message

1. **Register.** Each relay publishes its address, encryption keys, cryptographic role and long-term verification key. A signed registration binds these fields together. The ledger checks the original signing identity and requires a higher signed sequence number on each update.
2. **Commit.** Validators take turns proposing blocks under round-robin Proof of Authority. Each block header commits to the previous block and a SHA-256 Merkle root over its transactions.
3. **Build.** The sender queries a bootstrap node for the ledger's relay directory, orders relays by ID and wraps the message from exit to entry. Every intermediate layer contains the next address and the remaining encrypted packet.
4. **Forward.** Independent Rust processes communicate over TCP. Each relay authenticates and removes its layer, reads the next address and forwards the rest. The exit recovers the plaintext and broadcasts a hash of the message.
5. **Audit.** A verifier can check a transaction's inclusion against a block's Merkle root. A proof can establish that a relay registration was included in a block. It cannot establish that a recipient received a message.

<details>
<summary><strong>What goes on the blockchain?</strong></summary>

| Record | Contents | Authentication |
| --- | --- | --- |
| Relay registration | Identity, address, role and public keys | Both identity signatures, with continuity checks on updates |
| Policy update | Threat level, sequence and timestamp | Genesis signer’s hybrid signature bound to this network |
| Validator grant | Relay ID, signing key fingerprint, sequence and timestamp | Genesis signer’s hybrid signature bound to this network |
| Optional circuit record | Ordered relay IDs, creator and post-quantum hop count | Both signatures from the registered creator |
| Optional message record | Content hash, circuit ID, sender ID and timestamp | No individual sender signature |

The normal send operation forwards the onion over TCP. It does not automatically write the circuit or message record to the ledger. Publishing a circuit record makes the relay order visible to ledger readers.

</details>

### Two uses of hybrid cryptography

**Ledger signatures.** Blocks, registrations and circuit records use ECDSA over secp256k1 together with ML-DSA-65. Verification requires both signatures to pass.

**Layer encryption.** Each hop has its own key establishment mode. The sender derives a key with HKDF-SHA-256 and uses AES-256-GCM to encrypt and authenticate the layer.

| Hop mode | How the sender establishes key material |
| --- | --- |
| Classical | An ephemeral X25519 exchange with the relay's public key |
| Post-quantum | ML-KEM-768 encapsulation to the relay |
| Hybrid | Both mechanisms, with the ephemeral public key and ML-KEM ciphertext bound into key derivation |

I implemented the ledger, state transitions, cryptographic composition, packet formats, network protocol and verification tools. The underlying primitives come from established libraries, including RustCrypto and Open Quantum Safe. Tokio runs the asynchronous network. A command-line client and live dashboard expose registration, block production, messaging and proof verification.

## Live reconfiguration

A relay keeps its signing identity when it rotates its onion encryption keys. Once a signed policy change enters a block, relays whose roles change generate new encryption keys and submit signed updates. Repeating the same setting leaves the keys in place.

Here is how the policy places post-quantum layers on a route through node IDs 0 to 6. Positions count from 1 at the entry.

| Threat level | Post-quantum assignment | Positions using ML-KEM-768 |
| --- | --- | --- |
| Low | Every fourth node | 4 |
| Medium | Every third node | 3, 6 |
| High | Every second node | 2, 4, 6 |
| Critical | Every node | 1 through 7 |

**A live check with three processes** followed Medium → Critical → Low → Medium. The number of post-quantum relays changed from **1 → 3 → 0 → 1**. A tagged message reached the exit at each setting. With just three nodes, the Low policy never reaches a fourth position. This is why the actual route matters more than the policy label.

Critical uses ML-KEM at every node. The all-hybrid profile evaluated below runs both key establishment mechanisms at each hop in a separate in-process experiment.

## Exit placement

The selective and exit-hardened circuits differ only at the exit. The table also includes an all-classical baseline and an all-hybrid route.

![The selective route uses ML-KEM at positions 3 and 6. The exit-hardened route adds position 7. The all-hybrid route uses both mechanisms at every hop. The corresponding onions are 2,619, 3,677 and 8,133 bytes.](figures/profiles.png)

| Profile | Onion size | Route time | 95% confidence interval |
| --- | ---: | ---: | ---: |
| All-classical | 503 B | 405.7 µs | 400.7–412.1 µs |
| Selective | 2,619 B | 483.1 µs | 480.5–486.5 µs |
| Exit-hardened | 3,677 B | 543.8 µs | 542.7–545.1 µs |
| All-hybrid | 8,133 B | 1,009.3 µs | 1,000.7–1,022.6 µs |

**Changing the exit added 1,058 bytes and about 61 µs of processing.** Using both mechanisms at every hop more than doubled the processing time of the selective route.

I measured the 503-byte baseline with `generate_circuit_nodes(7, 0)` and the same 41-byte message. To reproduce it, run the [demo](#try-a-seven-hop-circuit) with `--pqc-interval 0` in place of `--profile exit-hardened`.

The columns come from two experiments. I measured binary onion sizes with a 41-byte message in the demonstration and timed wrapping and peeling a 256-byte payload in process with Criterion. The sizes exclude network addresses and transport framing. The timings exclude TCP.

<details>
<summary><strong>Component and ledger measurements</strong></summary>

| Operation | Estimate |
| --- | ---: |
| ML-KEM-768 encapsulation | 23.75 µs |
| Ephemeral X25519 exchange | 30.59 µs |
| Hybrid signing, 256 bytes | 281.7 µs |
| Hybrid verification, 256 bytes | 96.0 µs |
| Create and sign a block with 100 pending registrations | 6.69 ms |
| Verify a Merkle inclusion proof in a 1,000-leaf tree | 2.30 µs |

On this host, a single ML-KEM encapsulation took less time than the measured ephemeral X25519 exchange. The larger onion still had to carry the ML-KEM ciphertext. These operations cover only part of the work at a hop.

The measurements used an Apple M4 with 16 GB RAM, macOS, Rust 1.94.0, release optimisation and link-time optimisation. Criterion 0.5 produced the bootstrap confidence intervals for the route comparison.

</details>

## Network measurements

I ran each node as a separate operating-system process on the same Apple M4. After all relays registered, I sent 40 uniquely tagged messages in sequence per configuration. The ledger continued producing blocks every five seconds.

![Measured localhost TCP latency for 40 sends on each route. The three-node median was 0.52 ms with a range of 0.35 to 1.00 ms. The seven-node median was 1.73 ms with a range of 1.42 to 2.13 ms.](figures/latency.png)

The **three-node median was 0.52 ms** across two TCP links. The **seven-node median was 1.73 ms** across six. Both routes used the Medium policy.

An external process timestamped log arrivals from entry receipt to exit delivery. This interval includes forwarding and layer removal. It excludes route discovery, client-side wrapping and the client-to-entry connection. These are loopback measurements on one machine. They do not predict wide-area latency.

The test suite passed on macOS ARM64 and Linux x86-64. It covered circuit construction, message recovery, signature checks, Merkle proofs and key rotation, including rejection of an attempt to replace a registered signing identity.

## Security model

The thesis considers an observer who records traffic at one point today and may gain access to a quantum computer later. The analysis asks which layers still surround the payload at that observation point. It also examines ledger integrity when one component of a hybrid signature can no longer be trusted.

- **Confidentiality.** The exit sees plaintext. Protection on the final link depends on the final layer. Static relay keys provide no forward secrecy against later compromise.
- **Independence.** The thesis's multi-layer probability bound assumes a bounded attacker and independent failures. Several layers can share the same library and algorithm. Counting post-quantum hops alone cannot establish a security level.
- **Metadata.** The prototype uses deterministic paths and has no padding, mixing or cover traffic. It makes no general claim of resistance to traffic analysis.
- **Trust.** The ledger has one proposer per turn and no Byzantine quorum guarantee. Storage is optional. The original experiments assumed trusted bootstrap and administration. The current code authenticates seed replies and policy updates as described below.

**Future work** includes introducing short-lived relay keys and measuring the network across geographically separated hosts.

### Security fixes

A code review of the prototype found four issues. These fixes apply to the public implementation after the thesis measurements.

| Finding | Fix |
| --- | --- |
| Forged registrations could enter through a block or sync | Verify every registration and the scheduled block signer before committing state. |
| Replaying an older registration could restore obsolete keys | Require a strictly increasing signed sequence per relay. |
| Anyone could send unsigned policy commands | Require signed and replay-protected policy changes from the genesis signer. |
| Registering a relay automatically granted it a PoA turn | Require a separate, signed validator grant for each additional proposer. |

### Ledger and network checks in the current code

Anyone can register an unused relay ID. Only the genesis signer (node 0 in the CLI) can produce blocks initially. To add a validator, the operator signs a grant for a registered relay ID and the SHA-256 fingerprint of its hybrid signing key. The grant is bound to this genesis and carries a strictly increasing sequence shared across grants. It takes effect after its block commits. Changing a relay’s onion keys leaves its signing identity and permissions intact.

A relay that goes offline can interrupt a route through it. Only an offline **authorized validator** can stall the rotation at its turn. This prototype has no timeout-based replacement or grant revocation.

- **Block acceptance.** Local production, peer delivery and chain sync use the [same validation path](src/blockchain/chain.rs). Each block must match the scheduled validator and its previously trusted key. The ledger verifies registrations, grants, policies and circuit signatures in order before committing any changes. A failed sync leaves the previous chain intact.
- **Registration order.** Every relay signs a positive `sequence` with its keys. The local counter starts at 1 and includes pending updates. Older or repeated values are rejected. An operator can still change the relay back to a previous mode with a fresh signed update.
- **Bootstrap identity.** Obtain the genesis SHA-256 fingerprint from the local console of node 0 or another trusted channel. Joining nodes and clients verify a fresh challenge, the exact query and the signed response against that pin. This covers chain sync, relay discovery, the dashboard and Merkle proof queries. Any registered peer can serve signed chain history. Each node checks the entire extension against its trusted prefix. Clients still query node 0 for the directory, dashboard and proofs.
- **Operator authority.** Only node 0 can issue a policy change. Its optional Unix socket checks the caller's OS user ID. The other nodes verify both components of the genesis signer’s hybrid signature over a domain label, network fingerprint, sequence, timestamp and requested level. A newer command supersedes earlier ones even when it repeats the current level. Joining and restarting nodes replay committed policy transactions in block order.

Run the same version on every node. This version changes signed replies and moves policy updates onto the ledger. The default in-memory mode creates a new network and pin when the seed restarts. A pin authenticates the seed's replies. It does not encrypt the TCP connection or make the seed trustworthy. Any process running as the seed's OS user can use its enabled management socket.

Run the [ledger regression tests](tests/registry_integrity.rs) with `cargo test --locked --release --test registry_integrity`.

## Run the prototype

The [Rust implementation](src/) includes the ledger, onion network and command-line client. Use a local development machine and synthetic messages. The exit logs the delivered plaintext.

### Try a seven-hop circuit

Install Rust through rustup, a C compiler, CMake, Clang with libclang, pkg-config and OpenSSL development headers. The [toolchain file](rust-toolchain.toml) selects Rust 1.94.0. Native dependencies can take a few minutes to compile on the first build.

```sh
git clone https://github.com/IllestAlive/quantum-hybrid-onion-thesis.git
cd quantum-hybrid-onion-thesis
cargo test --release --locked
cargo build --release --locked --bin quantum-hybrid-onion
./target/release/quantum-hybrid-onion demo --nodes 7 --profile exit-hardened --message "Hello from Wroclaw over seven onion hops!"
```

This 41-byte example should produce a 3,677-byte onion, with post-quantum hops at positions 3, 6 and 7. The exit should recover the original message. This demo runs in one process. To compare the profiles above, change `exit-hardened` to `standard` or `defense-grade` and keep the message fixed.

### Start a local network and change the policy

In a Linux or macOS terminal, start the seed with a private socket directory. Leave out `--admin-socket` to disable management. The seed prints its public fingerprint after startup.

```sh
ADMIN_DIR=$(mktemp -d /tmp/qho.XXXXXXXX)
echo "$ADMIN_DIR/control.sock"
./target/release/quantum-hybrid-onion node --node-id 0 --port 9000 --admin-socket "$ADMIN_DIR/control.sock"
```

In another terminal, replace the placeholder with the 64 hex digits printed by the seed. Never take a pin from the connection you are trying to authenticate.

```sh
PIN='<genesis fingerprint>'
./target/release/quantum-hybrid-onion node --node-id 1 --port 9001 --peers 9000 --genesis-hash "$PIN"
```

Once the relays have registered, use a third terminal under the same OS account. Replace both placeholders with the values from the first terminal.

```sh
PIN='<genesis fingerprint>'
SOCKET='<path to control.sock>'
BIN=./target/release/quantum-hybrid-onion
"$BIN" dashboard --connect 127.0.0.1:9000 --genesis-hash "$PIN"
"$BIN" send --connect 127.0.0.1:9000 --genesis-hash "$PIN" --message 'Hello from the entry'
"$BIN" set-threat-level --admin-socket "$SOCKET" --level critical
```

The acknowledgement confirms that the seed queued the command. Wait for the policy block and the subsequent signed relay registrations before using the new route. Stop each node with Ctrl+C and use a fresh socket directory for the next run.

### Admit an additional validator

Wait for relay 1 to register. Get its `Signing key SHA-256` value from the relay’s own console over a trusted channel. Use the seed’s local socket to authorize that exact key. In-memory nodes generate a new identity each time.

```sh
KEY_HASH='<relay 1 signing key fingerprint>'
"$BIN" grant-validator --admin-socket "$SOCKET" --node-id 1 --key-hash "$KEY_HASH"
"$BIN" dashboard --connect 127.0.0.1:9000 --genesis-hash "$PIN"
```

The command queues a grant. Once the dashboard shows two validators, nodes 0 and 1 take turns. Leave the grant out to keep one proposer.

### Resume a local network

For a persistent network, give each process a separate private directory from the first run. Start node 0 first, then run the second command in another terminal with its trusted pin. The CLI prompts for a passphrase. Use a fresh private socket path on each seed launch if you enable administration.

```sh
./target/release/quantum-hybrid-onion node --node-id 0 --port 9000 --data-dir "$HOME/.qho/node0" --init
# In the second terminal
PIN='<genesis fingerprint>'
./target/release/quantum-hybrid-onion node --node-id 1 --port 9001 --peers 9000 --genesis-hash "$PIN" --data-dir "$HOME/.qho/node1" --init
```

**To restart**, repeat each command without `--init`. Use the original node ID and ports. Both nodes can check an explicit `--genesis-hash` against the encrypted pin. A private directory (mode `0700`) is locked while in use. Initialization requires an empty or new directory. A missing file, wrong passphrase, mismatched pin or invalid block stops recovery. Automation can pipe one line via `--passphrase-stdin`. Keep passphrases out of command arguments and logs.

| File | Recovery behavior |
| --- | --- |
| `unlock.age` | The passphrase unlocks the per-node age key used to decrypt the identity. |
| `identity.age` | Holds the signing identity, genesis fingerprint and latest reserved block number and hash. The node persists the reservation before signing and refuses to sign that height or any earlier one again. |
| `chain.sqlite3` | Stores public, confirmed blocks only. Replay rebuilds the registry, validator rotation, policy and sequence numbers. |

Pending transactions disappear on restart. Check the ledger before resubmitting an operator command. Onion secret keys live only in memory. After synchronization each restarted relay signs a higher-sequence registration with its fresh encryption keys. Wait for that registration to commit before sending traffic.

Nodes serve verified history while waiting for peers. A restored validator waits for every other known validator. A restored seed with known loopback peers needs a peer response. A standalone seed with no peer history or configuration can resume alone. Use `--peers` to supply reachable ports if the saved addresses are out of date or the backup predates peer registration. An observed history conflict or a missing reserved block keeps production paused. There is no automatic fork selection.

Back up the three files together while the process is stopped. Keep an independent copy of the pin and use the newest available peer history. If a process stops between reserving a height and saving its block, recovery needs a matching copy of that block. Rolling back the identity and every available copy of history together cannot be detected locally.

### Local network limits

The prototype allows 64 active inbound TCP connections per node and 32 outbound connections per process. TCP connections and the local operator socket have a two-second connect deadline. Each frame read or write gets five seconds, including the length prefix. Bootstrap and recovery keep their shorter two-second limit for the entire request.

A TCP frame can carry up to 16 MiB. Inbound handlers share a 64 MiB budget based on the declared payload lengths. Up to four writers can serialize frames concurrently. These limits cover network buffers. Decoded objects and the in-memory ledger use additional memory. A full chain snapshot must still fit in one frame.

If a local command times out waiting for acknowledgement, check the node’s current state before retrying. The operator may already have applied it.

### Automated checks

[GitHub Actions](.github/workflows/ci.yml) runs on pushes to `main` and on pull requests. To reproduce the checks locally on Linux or macOS, run these commands from the repository root.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
cargo build --release --locked --bin quantum-hybrid-onion
python3 tests/network_smoke.py
python3 tests/persistence_smoke.py
```

The [network test](tests/network_smoke.py) checks the private socket requirement, rejected joins, policy changes, late registration, message delivery, validator admission and recovery from incomplete TCP and operator requests. On failure it reports each node’s last observed height, expected block and policy sequence. It uses three loopback ports beginning at 24120. Set `QHO_TEST_PORT` to change the first port.

The [restart test](tests/persistence_smoke.py) uses three ports starting at 24220. It restarts a relay while the network is live, recovers a block missed by node 0, staggers shutdowns, restores an old validator backup and resends an already committed policy. Both scripts accept `QHO_TEST_PORT` and `QHO_TEST_BIN`.

### Run the TCP experiment

With the release binary built, run the [measurement script](scripts/measure_e2e_tcp.py) using Python 3.8 or later. It reads the pin from the seed process it starts, launches the other local nodes, waits for registrations, sends tagged messages and stops the processes it started.

```sh
python3 scripts/measure_e2e_tcp.py --nodes 3 --sends 40
python3 scripts/measure_e2e_tcp.py --nodes 7 --sends 40
```

The script uses loopback ports starting at 9100 and writes a CSV per network size under `evaluation_results/`. A repeat run replaces the CSV for that size. Use `--port-base` to select a different range. For in-process measurements, run `cargo bench --locked --bench crypto_benchmarks` or `cargo bench --locked --bench blockchain_benchmarks`.

<details>
<summary><strong>Where to start reading the code</strong></summary>

| Question | Source |
| --- | --- |
| How does a sender turn the registry into a route? | [Messaging client](src/app/client.rs) and [circuit construction](src/onion/circuit.rs) |
| How do nodes forward a packet or change roles? | [Node process](src/network/node_process.rs) and [TCP protocol](src/network/protocol.rs) |
| How are the two signature checks combined? | [Hybrid signatures](src/crypto/hybrid_sig.rs) |
| How are layers created and removed? | [Key establishment](src/crypto/hybrid.rs) and [onion messages](src/onion/message.rs) |
| How does the ledger validate updates and inclusion proofs? | [Registry state](src/blockchain/state.rs) and [Merkle tree](src/blockchain/merkle.rs) |
| Where are the checks and timing experiments? | [Integration tests](tests/) and [Criterion benchmarks](benches/) |

</details>

## Citation

Güzelsöz, Veysel (2026). *Quantum Resilient Hybrid Onion Layered Blockchain Application*. Master's thesis in Applied Computer Science, Wrocław University of Science and Technology.

[Machine-readable citation](CITATION.cff) · [Author profile](https://github.com/IllestAlive)

The source code, tests and benchmark harnesses accompany this research overview. The full thesis manuscript remains private. No open-source license is granted for this release. Third-party dependencies retain their own licenses.

[© 2026 Veysel Güzelsöz. All rights reserved.](COPYRIGHT.md)
