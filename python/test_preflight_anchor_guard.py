import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
GUARD = HERE / "preflight_anchor_guard.py"
VECTORS = json.loads((HERE / "gr01_gr06_vectors.json").read_text(encoding="utf-8"))["cases"]

GOOD_SHA = "dd63f0578792147e3190fb50ed3a915197745005"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class TestPreflightAnchorGuard(unittest.TestCase):
    def _run_case(self, case: dict):
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            # Invariant pack
            pack_bytes = b"schema_version: 1.0\npack: canonical\n"
            (d / "CANONICAL_INVARIANT_PACK.yaml").write_bytes(pack_bytes)
            pack_sha = sha256_bytes(pack_bytes)
            if case.get("tamper_pack"):
                (d / "CANONICAL_INVARIANT_PACK.yaml").write_bytes(pack_bytes + b"# tampered\n")

            # Canonical asset
            asset_name = "Ingridge Official Naming Definition.md"
            asset_bytes = b"# Ingridge Official Naming Definition\n"
            if case.get("missing_asset") != asset_name:
                (d / asset_name).write_bytes(asset_bytes)
            asset_sha = sha256_bytes(asset_bytes)

            # Acceptance receipt
            receipt = {
                "receipt_id": "rcpt-001",
                "scope": case.get("receipt_scope", "FULL_RELEASE"),
                "status": case.get("receipt_status", "ACCEPTED"),
            }
            rbytes = json.dumps(receipt).encode("utf-8")
            (d / "receipt.json").write_bytes(rbytes)
            rsha = sha256_bytes(rbytes)
            if case.get("tamper_receipt_sha"):
                rsha = "0" * 64

            # Repo anchor & remote HEAD mock
            base_sha = case.get("base_commit_sha", case.get("expected_sha", GOOD_SHA))
            repo_id = "YamRail/grounding-gate-demo" if case["id"] == "V22_REMOTE_HEAD_DRIFT" else "Yamrail/ingridge-gen-os"
            actual_remote = case.get("actual_remote_sha", base_sha) if "actual_remote_sha" in case else base_sha
            remote_mock = {repo_id: actual_remote}
            (d / "remote_heads.json").write_text(json.dumps(remote_mock), encoding="utf-8")

            manifest = {
                "target_repositories": [{"repo_id": repo_id, "type": "space", "base_commit_sha": base_sha}],
                "required_scope": case.get("required_scope", "FULL_RELEASE"),
                "acceptance_receipt_path": "receipt.json",
                "acceptance_receipt_sha256": rsha,
                "invariant_pack_path": "CANONICAL_INVARIANT_PACK.yaml",
                "invariant_pack_sha256": pack_sha,
                "canonical_assets": [{"path": asset_name, "sha256": asset_sha}],
            }
            mpath = d / "manifest.json"
            mpath.write_text(json.dumps(manifest), encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(GUARD), "--manifest", str(mpath), "--remote-heads-json", str(d / "remote_heads.json")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, case["expected_exit_code"], f"{case['id']}: stdout={proc.stdout} stderr={proc.stderr}")
            out = json.loads(proc.stdout)
            self.assertEqual(out["exit_code"], case["expected_exit_code"], case["id"])
            self.assertEqual(out["failed_gate"], case["expected_gate"], case["id"])


for _case in VECTORS:
    def _make(c):
        return lambda self: self._run_case(c)
    setattr(TestPreflightAnchorGuard, f"test_{_case['id']}", _make(_case))

if __name__ == "__main__":
    unittest.main()
