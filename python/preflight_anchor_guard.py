#!/usr/bin/env python3
"""Preflight Anchor Guard (Phase 1 Python prototype, stdlib only).

Evaluates GR_01..GR_06 sequentially in Fail-Closed mode:
  0  PASS_ALL_GATES
  21 GR_01_IMMUTABLE_SHA_ANCHOR_ENFORCEMENT
  22 GR_02_PREFLIGHT_REMOTE_HEAD_RECONCILIATION
  23 GR_03_TYPED_ACCEPTANCE_RECEIPT
  24 GR_04_SINGLE_UNIFIED_INVARIANT_PACK
  25 GR_05_NO_UNACCEPTED_STAGE_CHAINING
  26 GR_06_CANONICAL_ASSET_PLACEMENT_CHECK
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys
import urllib.request

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
SCOPE_RANK = {
    "VISUAL_ONLY": 1,
    "DOCS": 2,
    "DATA": 3,
    "SECURITY": 4,
    "FULL_RELEASE": 5,
}


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def emit(status: str, failed_gate, exit_code: int, reason: str, checked_hashes: dict) -> int:
    payload = {
        "status": status,
        "failed_gate": failed_gate,
        "exit_code": exit_code,
        "reason": reason,
        "checked_hashes": checked_hashes,
    }
    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return exit_code


def fetch_remote_head_live(repo: dict) -> str:
    kind = repo.get("type", "space")
    repo_id = repo["repo_id"]
    if kind == "github":
        url = f"https://api.github.com/repos/{repo_id}/commits/main"
    elif kind == "dataset":
        url = f"https://huggingface.co/api/datasets/{repo_id}"
    else:
        url = f"https://huggingface.co/api/spaces/{repo_id}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data.get("sha") or ""


def evaluate(manifest: dict, base_dir: pathlib.Path, remote_heads_mock: dict = None) -> int:
    checked = {}
    repos = manifest.get("target_repositories") or []
    if not repos:
        return emit("FAIL", "GR_01", 21, "target_repositories is empty", checked)

    # GR_01: Immutable 40-hex SHA anchor enforcement
    for r in repos:
        sha = r.get("base_commit_sha", "")
        if not isinstance(sha, str) or not SHA40_RE.match(sha):
            return emit(
                "FAIL",
                "GR_01",
                21,
                f"Invalid or abstract base_commit_sha for {r.get('repo_id')}: {sha!r}",
                checked,
            )

    # GR_02: Preflight remote HEAD reconciliation
    for r in repos:
        rid = r.get("repo_id")
        expected = r["base_commit_sha"]
        try:
            if remote_heads_mock is not None:
                if rid not in remote_heads_mock or remote_heads_mock[rid] is None:
                    raise RuntimeError(f"remote head unavailable for {rid}")
                actual = remote_heads_mock[rid]
            else:
                actual = fetch_remote_head_live(r)
        except Exception as exc:
            return emit("FAIL", "GR_02", 22, f"Remote HEAD fetch failed for {rid}: {exc}", checked)
        checked[f"remote_head:{rid}"] = actual
        if actual != expected:
            return emit(
                "FAIL",
                "GR_02",
                22,
                f"Remote HEAD drift for {rid}: expected={expected}, actual={actual}",
                checked,
            )

    # GR_03: Typed acceptance receipt & scope check
    req_scope = manifest.get("required_scope", "FULL_RELEASE")
    receipt_path_str = manifest.get("acceptance_receipt_path")
    expected_receipt_sha = manifest.get("acceptance_receipt_sha256", "")
    if not receipt_path_str:
        return emit("FAIL", "GR_03", 23, "Missing acceptance_receipt_path", checked)
    rpath = pathlib.Path(receipt_path_str)
    if not rpath.is_absolute():
        rpath = base_dir / rpath
    if not rpath.is_file():
        return emit("FAIL", "GR_03", 23, f"Acceptance receipt file not found: {rpath}", checked)
    actual_rsha = sha256_file(rpath)
    checked["acceptance_receipt_sha256"] = actual_rsha
    if not SHA64_RE.match(expected_receipt_sha) or actual_rsha != expected_receipt_sha:
        return emit("FAIL", "GR_03", 23, "Acceptance receipt SHA-256 mismatch or invalid", checked)
    try:
        receipt = json.loads(rpath.read_text(encoding="utf-8"))
    except Exception as exc:
        return emit("FAIL", "GR_03", 23, f"Acceptance receipt JSON parse failed: {exc}", checked)
    rec_scope = receipt.get("scope", "")
    if rec_scope not in SCOPE_RANK or req_scope not in SCOPE_RANK:
        return emit("FAIL", "GR_03", 23, f"Invalid scope enum: receipt={rec_scope!r}, required={req_scope!r}", checked)
    if SCOPE_RANK[rec_scope] < SCOPE_RANK[req_scope]:
        return emit(
            "FAIL",
            "GR_03",
            23,
            f"Insufficient receipt scope: got {rec_scope}, required {req_scope}",
            checked,
        )

    # GR_04: Single unified invariant pack SHA-256 check
    pack_path_str = manifest.get("invariant_pack_path")
    expected_pack_sha = manifest.get("invariant_pack_sha256", "")
    if not pack_path_str:
        return emit("FAIL", "GR_04", 24, "Missing invariant_pack_path", checked)
    ppath = pathlib.Path(pack_path_str)
    if not ppath.is_absolute():
        ppath = base_dir / ppath
    if not ppath.is_file():
        return emit("FAIL", "GR_04", 24, f"Invariant pack missing: {ppath}", checked)
    actual_psha = sha256_file(ppath)
    checked["invariant_pack_sha256"] = actual_psha
    if not SHA64_RE.match(expected_pack_sha) or actual_psha != expected_pack_sha:
        return emit("FAIL", "GR_04", 24, "Invariant pack SHA-256 mismatch", checked)

    # GR_05: No unaccepted stage chaining
    base_status = receipt.get("status", "")
    if base_status != "ACCEPTED":
        return emit(
            "FAIL",
            "GR_05",
            25,
            f"Unaccepted stage chaining blocked: base receipt status={base_status!r}",
            checked,
        )

    # GR_06: Canonical asset placement & SHA-256 check
    assets = manifest.get("canonical_assets") or []
    for asset in assets:
        apath = pathlib.Path(asset.get("path", ""))
        if not apath.is_absolute():
            apath = base_dir / apath
        exp_asha = asset.get("sha256", "")
        if not apath.is_file():
            return emit("FAIL", "GR_06", 26, f"Canonical asset missing: {asset.get('path')}", checked)
        act_asha = sha256_file(apath)
        checked[f"asset:{asset.get('path')}"] = act_asha
        if not SHA64_RE.match(exp_asha) or act_asha != exp_asha:
            return emit("FAIL", "GR_06", 26, f"Canonical asset SHA-256 mismatch: {asset.get('path')}", checked)

    return emit("PASS", None, 0, "All GR_01..GR_06 gates passed", checked)


def main() -> int:
    parser = argparse.ArgumentParser(description="Preflight Anchor Guard (GR_01..GR_06)")
    parser.add_argument("--manifest", required=True, help="Path to input task manifest JSON")
    parser.add_argument("--remote-heads-json", default=None, help="Offline mock JSON mapping repo_id -> remote HEAD SHA")
    args = parser.parse_args()

    mpath = pathlib.Path(args.manifest).resolve()
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    remote_mock = None
    if args.remote_heads_json:
        remote_mock = json.loads(pathlib.Path(args.remote_heads_json).read_text(encoding="utf-8"))
    return evaluate(manifest, mpath.parent, remote_mock)


if __name__ == "__main__":
    sys.exit(main())
