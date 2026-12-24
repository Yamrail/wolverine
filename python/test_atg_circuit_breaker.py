#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "atg_circuit_breaker.py")
VECTORS_PATH = os.path.join(HERE, "atg_cb_vectors.json")


class TestAtgCircuitBreaker(unittest.TestCase):
    def test_all_shared_vectors_via_subprocess(self):
        with open(VECTORS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        for v in data["vectors"]:
            cid = v["input"]["case_id"]
            exp = v["expected"]
            proc = subprocess.run(
                [sys.executable, SCRIPT],
                input=json.dumps(v["input"]),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, exp["exit_code"], f"{cid} exit_code mismatch")
            actual = json.loads(proc.stdout)
            self.assertEqual(actual, exp, f"{cid} receipt mismatch")


if __name__ == "__main__":
    unittest.main()
