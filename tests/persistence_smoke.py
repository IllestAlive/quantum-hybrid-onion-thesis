"""Restart real TCP nodes, including an out-of-date validator due to sign next."""

import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import closing

BIN = os.environ.get("QHO_TEST_BIN", "target/release/quantum-hybrid-onion")
PORT = int(os.environ.get("QHO_TEST_PORT", "24220"))


@unittest.skipUnless(os.name == "posix", "Uses the local Unix operator socket")
class PersistentNetwork(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.data = [self.root / str(i) for i in range(3)]
        self.passwords = [secrets.token_urlsafe(32) for _ in self.data]
        self.nodes = {}
        self.logs = {}
        self.keys = {}

    def stop(self, i):
        proc = self.nodes.pop(i, None)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def log(self, i):
        return self.logs[i].read_text(errors="replace")

    def wait(self, label, check):
        until = time.monotonic() + 60
        while time.monotonic() < until:
            for i, proc in self.nodes.items():
                if proc.poll() is not None:
                    self.fail(f"Node {i} exited during {label}\n{self.log(i)[-1500:]}")
            if check():
                return
            time.sleep(0.08)
        self.fail(f"Timeout during {label}\n" + "\n".join(self.log(i)[-900:] for i in self.nodes))

    def start(self, i):
        fresh = i not in self.keys
        args = [BIN, "node", "--node-id", str(i), "--port", str(PORT + i),
                "--block-interval", "2200" if i == 1 else "600",
                "--data-dir", self.data[i], "--passphrase-stdin"]
        if fresh:
            args.append("--init")
        if i:
            args.extend(["--peers", str(PORT)])
        else:
            self.admin = self.root / f"admin-{time.monotonic_ns()}.sock"
            args.extend(["--admin-socket", self.admin])
            if fresh:
                # The very first block cannot depend on a yet-unregistered peer.
                args.extend(["--peers", str(PORT + 1)])
        if 0 in self.keys:
            args.extend(["--genesis-hash", self.keys[0]])
        self.logs[i] = self.root / f"node-{i}-{time.monotonic_ns()}.log"
        with self.logs[i].open("w") as log:
            proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=log,
                                    stderr=subprocess.STDOUT, text=True,
                                    env=dict(os.environ, RUST_LOG="info"))
        self.nodes[i] = proc
        self.addCleanup(self.stop, i)
        with proc.stdin:
            proc.stdin.write(self.passwords[i] + "\n")
        fingerprint = re.compile(r"(?:Genesis|Signing key) SHA-256: ([0-9a-f]{64})")
        self.wait(f"identity {i}", lambda: fingerprint.search(self.log(i)))
        value = fingerprint.search(self.log(i))[1]
        self.assertEqual(self.keys.setdefault(i, value), value)

    def blocks(self, i):
        path = self.data[i] / "chain.sqlite3"
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
            return [json.loads(body) for body, in db.execute("SELECT body FROM blocks ORDER BY height")]

    def tip(self, i):
        return len(self.blocks(i)) - 1

    def transactions(self, kind, i=0):
        return [tx[kind] for block in self.blocks(i) for tx in block["transactions"] if kind in tx]

    def registration(self, i):
        return next((r for r in reversed(self.transactions("RegisterNode")) if r["node_id"] == i), {})

    def command(self, cmd, *args):
        return subprocess.run([BIN, cmd, "--admin-socket", self.admin, *args],
                              capture_output=True, check=True, timeout=10, text=True).stdout

    def test_restart_and_catch_up(self):
        for i in range(3):
            self.start(i)
            self.wait(f"registration {i}", lambda: self.registration(i))
        self.assertIn("sequence 1", self.command("set-threat-level", "--level", "critical"))
        self.wait("committed policy", lambda: self.transactions("PolicyUpdate"))
        policy = self.transactions("PolicyUpdate")[0]
        self.wait("rotation", lambda: all(self.registration(i)["pqc_pk"] for i in range(3)))

        # Restart just the relay. Its signing fingerprint stays, its onion key changes.
        old = self.registration(2)
        self.stop(2)
        self.start(2)
        self.wait("relay renewal", lambda: self.registration(2)["sequence"] > old["sequence"])
        self.assertNotEqual(self.registration(2)["pqc_pk"], old["pqc_pk"])
        self.assertIn("policy_sequence=1", self.log(2))
        tag = "delivery-after-restart"
        subprocess.run([BIN, "send", "--connect", f"127.0.0.1:{PORT}",
                        "--genesis-hash", self.keys[0], "--message", tag],
                       capture_output=True, check=True, timeout=10)
        self.wait("delivery using new onion keys", lambda: tag in self.log(2))
        self.assertIn("sequence 1", self.command("grant-validator", "--node-id", "1",
                                                "--key-hash", self.keys[1]))
        self.wait("second signer", lambda: "produced block #" in self.log(1))
        self.wait("relay caught up", lambda: self.transactions("GrantValidator", 2))
        self.stop(2)

        # After an even block, validator 1 is next. Pause between timer ticks so
        # the backup contains a consistent identity and ledger at that exact turn.
        self.wait("turn of validator 1", lambda: self.tip(1) % 2 == 0)
        self.nodes[1].send_signal(signal.SIGSTOP)
        try:
            os.waitpid(self.nodes[1].pid, os.WUNTRACED)
            saved = self.tip(1)
            self.assertEqual(saved % 2, 0)
            backup = self.root / "backup"
            shutil.copytree(self.data[1], backup)
            self.stop(0)
            self.assertEqual(self.tip(0), saved)
        finally:
            self.nodes[1].send_signal(signal.SIGCONT)

        self.wait("missed block", lambda: self.tip(1) == saved + 1)
        missed = self.blocks(1)[-1]
        self.assertEqual(missed["header"]["validator_id"], 1)
        self.start(0)
        self.wait("seed catches up and signs", lambda: self.tip(0) >= saved + 2)
        self.assertEqual(self.blocks(0)[saved + 1], missed)

        # Shut down at different heights, then start a stale signer in isolation.
        self.wait("new validator block", lambda: self.tip(1) >= saved + 3 and self.tip(1) % 2 == 1)
        latest = self.tip(1)
        self.wait("next seed block", lambda: self.tip(0) > latest)
        self.stop(1)
        self.stop(0)
        prefix = self.blocks(0)
        self.data[1] = backup
        self.start(1)
        self.wait("startup gate", lambda: "waiting for verified history" in self.log(1))
        time.sleep(3)  # past the first production tick
        self.assertEqual(self.tip(1), saved)
        self.assertNotIn("produced block #", self.log(1))
        self.start(0)
        self.start(2)
        self.wait("network resumed", lambda: min(self.tip(i) for i in range(3)) >= len(prefix) + 1)
        for i in range(3):
            self.assertEqual(self.blocks(i)[:len(prefix)], prefix)
        self.assertIn("produced block #", self.log(1))

        # Replay the exact signed transaction over the real transport after restart.
        body = json.dumps({"NewTransaction": {"PolicyUpdate": policy}}).encode()
        with socket.create_connection(("127.0.0.1", PORT), timeout=5) as stream:
            stream.sendall(len(body).to_bytes(4, "big") + body)
        self.wait("rejected replay", lambda: "Stale policy update" in self.log(0))
        self.assertIn("sequence 2", self.command("set-threat-level", "--level", "medium"))
        self.wait("new policy committed", lambda: len(self.transactions("PolicyUpdate")) >= 2)
        self.assertEqual([p["sequence"] for p in self.transactions("PolicyUpdate")], [1, 2])


if __name__ == "__main__":
    unittest.main()
