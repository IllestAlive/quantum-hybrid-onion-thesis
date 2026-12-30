#!/usr/bin/env python3
"""Localhost TCP-inclusive end-to-end onion latency measurement.

Spawns an N-node network (separate OS processes, real TCP over loopback),
waits until every node's RegisterNode transaction is anchored in chain state,
then sends K uniquely tagged messages through the deterministic circuit and
measures, for each send, the wall-clock time from the ENTRY node logging
"received onion forward" to the EXIT node logging "message delivered".

The measurement is purely external: node binaries are unmodified; log lines
(env_logger -> stderr) are timestamped on arrival by this orchestrator
(single process, single monotonic clock). Pipe delivery adds microseconds,
which is negligible at the millisecond scale measured here.

Usage:  python3 scripts/measure_e2e_tcp.py --nodes 7 --sends 40
Output: evaluation_results/e2e_tcp_localhost_<N>n.csv  (+ summary on stdout)
"""

import argparse
import os
import re
import secrets
import statistics
import subprocess
import sys
import threading
import time

BIN = os.path.join(os.path.dirname(__file__), "..", "target", "release", "quantum-hybrid-onion")
OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "evaluation_results")

RE_PROGRESS = re.compile(r"Node (\d+): (height=\d+ expected_block=\d+ policy_sequence=\d+)$")
RE_FORWARD = re.compile(r"Node (\d+): received onion forward")
RE_DELIVER = re.compile(r"Node (\d+): .* message delivered .*hash=")


class NodeProc:
    def __init__(self, node_id, port, peers, block_interval, pin=None, admin_socket=None):
        args = [BIN, "node", "--node-id", str(node_id), "--port", str(port),
                "--block-interval", str(block_interval)]
        if peers:
            args += ["--peers", ",".join(str(p) for p in peers)]
        if pin:
            args += ["--genesis-hash", pin]
        if admin_socket:
            args += ["--admin-socket", str(admin_socket)]
        env = dict(os.environ, RUST_LOG="info")
        self.node_id = node_id
        self.proc = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.key_hash = None
        self.pin = pin
        self.ready = threading.Event()
        self.stdout_thread = threading.Thread(target=self._stdout, daemon=True)
        self.stdout_thread.start()
        self.progress = "no state reported"
        self.events = []           # (t_ns, kind, line)
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._reader, daemon=True)
        self.thread.start()

    def _stdout(self):
        # The pin comes from the process we spawned, never from a TCP reply.
        for raw in self.proc.stdout:
            key = re.fullmatch(rb"Signing key SHA-256: ([0-9a-f]{64})", raw.strip())
            if key:
                self.key_hash = key.group(1).decode("ascii")
            match = re.fullmatch(rb"Genesis SHA-256: ([0-9a-f]{64})", raw.strip())
            if match:
                self.pin = match.group(1).decode("ascii")
                self.ready.set()

    def _reader(self):
        for raw in self.proc.stderr:
            t = time.monotonic_ns()
            line = raw.decode("utf-8", "replace").rstrip()
            progress = RE_PROGRESS.search(line)
            if progress and int(progress[1]) == self.node_id:
                with self.lock:
                    self.progress = progress[2]
                continue
            kind = None
            if RE_FORWARD.search(line):
                kind = "forward"
            elif RE_DELIVER.search(line):
                kind = "deliver"
            if kind:
                with self.lock:
                    self.events.append((t, kind, line))

    def events_after(self, t_ns, kind, contains=None):
        with self.lock:
            return [(t, k, l) for (t, k, l) in self.events
                    if t >= t_ns and k == kind and (contains is None or contains in l)]

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)
        self.thread.join()
        self.stdout_thread.join()
        self.proc.stdout.close()
        self.proc.stderr.close()


def count_nodes(port, pin):
    result = subprocess.run(
        [BIN, "dashboard", "--connect", f"127.0.0.1:{port}", "--genesis-hash", pin],
        capture_output=True, text=True, timeout=5, check=True)
    # A relay can forward traffic without ever taking a PoA turn.
    match = re.search(r"(\d+)\s+classical,\s+(\d+)\s+PQC", result.stdout)
    if not match:
        raise ValueError("Missing relay counts in signed dashboard response")
    return sum(map(int, match.groups()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nodes", type=int, default=7)
    ap.add_argument("--sends", type=int, default=40)
    ap.add_argument("--port-base", type=int, default=9100)
    ap.add_argument("--block-interval", type=int, default=5000,
                    help="block production interval in ms (default = system default 5000)")
    args = ap.parse_args()

    n, base = args.nodes, args.port_base
    print(f"# spawning {n} nodes on ports {base}..{base + n - 1} "
          f"(block interval {args.block_interval} ms)")
    nodes = {}
    try:
        nodes[0] = NodeProc(0, base, [], args.block_interval)
        if not nodes[0].ready.wait(timeout=10):
            raise RuntimeError("Seed did not publish a local genesis pin")
        pin = nodes[0].pin
        for i in range(1, n):
            nodes[i] = NodeProc(i, base + i, [base], args.block_interval, pin=pin)
            time.sleep(0.3)

        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if any(node.proc.poll() is not None for node in nodes.values()):
                raise RuntimeError("A node exited before registration")
            if count_nodes(base, pin) >= n:
                break
            time.sleep(1.0)
        else:
            raise RuntimeError("Timed out waiting for node registrations")
        print(f"# all {n} nodes registered on-chain; starting {args.sends} sends")
        time.sleep(2.0)

        rows = []
        for k in range(args.sends):
            tag = f"e2e-{k}-{secrets.token_hex(4)}"
            t_launch = time.monotonic_ns()
            r = subprocess.run(
                [BIN, "send", "--connect", f"127.0.0.1:{base}",
                 "--genesis-hash", pin, "--message", tag, "--max-nodes", str(n)],
                capture_output=True, text=True, timeout=30)
            client_ms = (time.monotonic_ns() - t_launch) / 1e6
            m = re.search(r"Circuit \(ids\)\s*:\s*\[(.*?)\]", r.stdout)
            if not m:
                print(f"send {k}: no circuit in client output; skipping", file=sys.stderr)
                continue
            ids = [int(x) for x in m.group(1).split(",")]
            entry, exit_ = ids[0], ids[-1]

            # Wait for the exit node to log delivery of this tagged message.
            t1 = None
            wait_until = time.time() + 15
            while time.time() < wait_until:
                ev = nodes[exit_].events_after(t_launch, "deliver", contains=tag)
                if ev:
                    t1 = ev[0][0]
                    break
                time.sleep(0.002)
            if t1 is None:
                print(f"send {k}: delivery not observed; skipping", file=sys.stderr)
                continue

            fwd = nodes[entry].events_after(t_launch, "forward")
            if not fwd:
                print(f"send {k}: entry forward not observed; skipping", file=sys.stderr)
                continue
            t0 = fwd[0][0]
            rows.append((k, n, entry, exit_, (t1 - t0) / 1e6, client_ms))
            time.sleep(0.15)
    finally:
        for np_ in nodes.values():
            np_.stop()

    if not rows:
        print("no successful measurements", file=sys.stderr)
        sys.exit(1)

    os.makedirs(OUT_DIR, exist_ok=True)
    csv_path = os.path.join(OUT_DIR, f"e2e_tcp_localhost_{n}n.csv")
    with open(csv_path, "w") as f:
        f.write("send,nodes,entry_id,exit_id,entry_to_exit_ms,client_total_ms\n")
        for row in rows:
            f.write(f"{row[0]},{row[1]},{row[2]},{row[3]},{row[4]:.3f},{row[5]:.1f}\n")

    lat = sorted(r[4] for r in rows)
    q = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))]
    print(f"\n=== {n}-node localhost TCP entry->exit latency ({len(lat)} sends) ===")
    print(f"  median {statistics.median(lat):.2f} ms | mean {statistics.fmean(lat):.2f} ms"
          f" | min {lat[0]:.2f} | p10 {q(0.10):.2f} | p90 {q(0.90):.2f} | max {lat[-1]:.2f}")
    print(f"  per-hop traversal (median / (n-1) links): "
          f"{statistics.median(lat) / max(1, n - 1):.2f} ms")
    print(f"  csv: {csv_path}")


if __name__ == "__main__":
    main()
