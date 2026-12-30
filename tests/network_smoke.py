"""Exercise the local operator and bootstrap contracts with separate node processes."""

import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import measure_e2e_tcp as network

BIN = os.environ.get("QHO_TEST_BIN", network.BIN)
network.BIN = BIN
PORT = int(os.environ.get("QHO_TEST_PORT", "24120"))


@unittest.skipUnless(os.name == "posix", "Local operator commands use Unix sockets")
class NetworkSmoke(unittest.TestCase):
    def cli(self, *args, ok=True):
        result = subprocess.run([BIN, *args], text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def wait_for(self, check):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(0.2)
        self.fail("Timed out waiting for local network")

    def test_pinned_join_and_operator(self):
        self.nodes = []
        try:
            self.exercise_network()
        except (AssertionError, OSError, subprocess.SubprocessError, ValueError) as err:
            snapshots = []
            for node in self.nodes:
                with node.lock:
                    snapshots.append(f"node {node.node_id}: {node.progress}")
            self.fail(f"{err}\nLast node states\n" + "\n".join(snapshots))

    def exercise_network(self):
        directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "admin.sock"
        # A local socket is opt-in and must live in a private directory.
        public_dir = Path(directory.name) / "public"
        public_dir.mkdir()
        public_dir.chmod(0o755)
        denied = self.cli("node", "--node-id", "0", "--port", str(PORT),
                          "--admin-socket", public_dir / "admin.sock", ok=False)
        self.assertIn("private admin socket directory", denied.stderr)
        seed = network.NodeProc(0, PORT, [], 600, admin_socket=path)
        self.nodes.append(seed)
        self.addCleanup(seed.stop)
        self.assertTrue(seed.ready.wait(10), "No fingerprint from the seed process")
        pin = seed.pin
        endpoint = ["--connect", f"127.0.0.1:{PORT}", "--genesis-hash", pin]
        join = ["node", "--node-id", "1", "--port", str(PORT + 1), "--peers", str(PORT)]
        self.cli(*join, ok=False)
        self.cli(*join, "--genesis-hash", pin, "--admin-socket", directory.name, ok=False)
        wrong_pin = "00" * 32
        self.cli(*join, "--genesis-hash", wrong_pin, ok=False)
        self.cli("dashboard", *endpoint[:-1], wrong_pin, ok=False)
        self.cli("set-threat-level", "--level", "critical", "--connect", endpoint[1], ok=False)

        def add_node(i):
            node = network.NodeProc(i, PORT + i, [PORT], 600, pin=pin)
            self.nodes.append(node)
            self.addCleanup(node.stop)
            self.wait_for(lambda: network.count_nodes(PORT, pin) == i + 1)
            return node

        def policy(level, sequence):
            result = self.cli("set-threat-level", "--admin-socket", path, "--level", level)
            self.assertIn(f"sequence {sequence}", result.stdout)

        def delivered(exit_node, tag, expected_pq):
            def converged():
                dashboard = self.cli("dashboard", *endpoint).stdout
                return re.search(rf"\b{expected_pq}\s+PQC\b", dashboard)

            self.wait_for(converged)
            start = time.monotonic_ns()
            self.cli("send", *endpoint, "--message", tag)
            self.wait_for(lambda: exit_node.events_after(start, "deliver", tag))

        second = add_node(1)
        policy("critical", 1)
        delivered(second, "after-escalation", 2)
        # A late joiner must learn the current policy before its first registration.
        third = add_node(2)
        delivered(third, "after-join", 3)
        policy("low", 2)
        delivered(third, "after-deescalation", 0)
        policy("medium", 3)
        delivered(third, "after-restore", 1)

        def height(validators):
            status = self.cli("dashboard", *endpoint).stdout
            match = re.search(r"Block #(\d+)\s+\|\s+(\d+) validators?", status)
            self.assertIsNotNone(match, status)
            return int(match[1]) if int(match[2]) == validators else 0

        # The last relay can go offline without blocking the other two.
        third.proc.terminate()
        third.proc.wait(timeout=5)
        before = height(1)
        self.assertGreater(before, 0)
        self.wait_for(lambda: height(1) >= before + 3)
        grant = ["grant-validator", "--admin-socket", path, "--node-id", "1", "--key-hash"]
        self.cli(*grant, wrong_pin, ok=False)
        self.assertIsNotNone(second.key_hash)
        self.assertIn("sequence 1", self.cli(*grant, second.key_hash).stdout)
        self.wait_for(lambda: height(2) > 0)
        before = height(2)
        self.wait_for(lambda: height(2) >= before + 4)

        # Stall both transports while a separate client queries the seed.
        with socket.create_connection(("127.0.0.1", PORT), timeout=8) as stalled, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as operator:
            operator.settimeout(8)
            operator.connect(str(path))
            operator.sendall(b"\x05")  # grant opcode without a relay ID or key
            stalled.sendall(b"\x00")  # incomplete TCP length prefix
            self.cli("dashboard", *endpoint)
            self.assertEqual(stalled.recv(1), b"")
            self.assertEqual(operator.recv(1), b"")
        self.assertGreater(height(2), before + 4)
        policy("medium", 4)
        self.wait_for(lambda: "policy_sequence=4" in seed.progress)


if __name__ == "__main__":
    unittest.main()
