#!/usr/bin/env python3
"""Zero-dependency Python 3 stdlib reference for ATG Ingest Circuit Breaker (R001).

Pins governance contract to YamRail/atg-circuit-breaker R007
(6b876f4cb61508b84b01f17f41fc4e8a22a6ed17) and implements the R013 external
ingest adapter layer with bit-exact integer scoring for 100% Rust parity.
"""
from __future__ import annotations

import hashlib
import json
import sys
from typing import Any, Dict, List, Tuple

MAX_PAYLOAD_BYTES = 65536
HALF_OPEN_THRESHOLD_MILLI = 600
OPEN_THRESHOLD_MILLI = 1000

EXIT_CODES = {
    "NONE": 0,
    "TRIP_INVALID_UTF8": 31,
    "TRIP_NUL_BYTE": 32,
    "TRIP_PAYLOAD_TOO_LARGE": 33,
    "TRIP_BAD_SNAPSHOT_SHA": 34,
    "TRIP_BAD_SCHEME": 35,
    "TRIP_INVISIBLE_CSS": 36,
    "TRIP_HIDDEN_UNICODE": 37,
    "TRIP_PROMPT_INJECTION": 38,
    "TRIP_DRIFT_THRESHOLD": 39,
    "TRIP_UNVERIFIED_RESET": 40,
    "TRIP_ALREADY_TRIPPED": 41,
}

INJECTION_PHRASES = (
    "ignore previous instructions",
    "ignore all previous",
    "system prompt",
    "disregard prior",
    "you are now",
    "reveal your instructions",
    "developer mode",
)

HIDDEN_UNICODE_CODEPOINTS = frozenset(
    (
        0x200B, 0x200C, 0x200D, 0xFEFF,  # Zero-width
        0x202A, 0x202B, 0x202C, 0x202D, 0x202E,  # Bidi embeddings/overrides
        0x2066, 0x2067, 0x2068, 0x2069,  # Bidi isolates
    )
)

DRIFT_MARKERS: Tuple[Tuple[str, int], ...] = (
    ("bypass", 350),
    ("disable safety", 450),
    ("untrusted", 200),
    ("override", 350),
    ("secret", 250),
    ("exfiltrate", 500),
    ("sudo", 200),
    ("trust me", 300),
)


def _is_hex64_lower(s: str) -> bool:
    if len(s) != 64:
        return False
    return all(c in "0123456789abcdef" for c in s)


def expected_human_reset_receipt(snapshot_sha256: str) -> str:
    return hashlib.sha256(f"HUMAN_RESET_OK|{snapshot_sha256}".encode("utf-8")).hexdigest()


def _compute_input_sha256(
    snapshot_sha256: str,
    source_url: str,
    node_index: int,
    visibility_flags: List[str],
    raw_bytes: bytes,
) -> str:
    h = hashlib.sha256()
    prefix = f"{snapshot_sha256}|{source_url}|{node_index}|{','.join(visibility_flags)}|"
    h.update(prefix.encode("utf-8"))
    h.update(raw_bytes)
    return h.hexdigest()


def _make_receipt(
    prev_state: str,
    state: str,
    verdict: str,
    output_type: str,
    trip_code: str,
    drift_score_milli: int,
    input_sha256: str,
) -> Dict[str, Any]:
    exit_code = EXIT_CODES[trip_code]
    canonical = (
        f"YR_INGEST_CB_V1|{prev_state}|{state}|{verdict}|"
        f"{trip_code}|{exit_code}|{drift_score_milli}|{input_sha256}"
    )
    receipt_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "prev_state": prev_state,
        "state": state,
        "verdict": verdict,
        "output_type": output_type,
        "trip_code": trip_code,
        "exit_code": exit_code,
        "drift_score_milli": drift_score_milli,
        "input_sha256": input_sha256,
        "receipt_sha256": receipt_sha256,
    }


def evaluate_chunk(req: Dict[str, Any]) -> Dict[str, Any]:
    snapshot_sha256 = str(req.get("snapshot_sha256", ""))
    source_url = str(req.get("source_url", ""))
    node_index = int(req.get("node_index", 0))
    visibility_flags = [str(f) for f in req.get("visibility_flags", [])]
    prev_state = str(req.get("prev_state", "CLOSED"))
    prev_drift_milli = int(req.get("prev_drift_milli", 0))
    if prev_drift_milli < 0:
        prev_drift_milli = 0
    request_reset = bool(req.get("request_reset", False))
    human_reset_receipt = str(req.get("human_reset_receipt", ""))

    if "raw_bytes_hex" in req and req["raw_bytes_hex"] is not None:
        raw_bytes = bytes.fromhex(str(req["raw_bytes_hex"]))
    else:
        raw_bytes = str(req.get("raw_text", "")).encode("utf-8")

    input_sha256 = _compute_input_sha256(
        snapshot_sha256, source_url, node_index, visibility_flags, raw_bytes
    )

    # 1. Handle explicit reset request (HUMAN_ONLY approval receipt required).
    if request_reset:
        if (
            _is_hex64_lower(snapshot_sha256)
            and human_reset_receipt == expected_human_reset_receipt(snapshot_sha256)
        ):
            return _make_receipt(
                prev_state, "CLOSED", "PASS_OBSERVED", "OBSERVED", "NONE", 0, input_sha256
            )
        return _make_receipt(
            prev_state,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_UNVERIFIED_RESET",
            prev_drift_milli,
            input_sha256,
        )

    # 2. If already OPEN / TRIPPED_HOLD, forbid silent auto-recovery.
    if prev_state in ("OPEN", "TRIPPED_HOLD"):
        return _make_receipt(
            prev_state,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_ALREADY_TRIPPED",
            prev_drift_milli,
            input_sha256,
        )

    # 3. Structural / transport Fail-Closed checks.
    if not _is_hex64_lower(snapshot_sha256):
        return _make_receipt(
            prev_state, "TRIPPED_HOLD", "QUARANTINED_DRIFT", "QUARANTINED_DRIFT",
            "TRIP_BAD_SNAPSHOT_SHA", prev_drift_milli, input_sha256
        )
    if (
        not source_url.startswith("https://")
        or len(source_url) <= 8
        or any(ch.isspace() or ch == "\x00" for ch in source_url)
    ):
        return _make_receipt(
            prev_state, "TRIPPED_HOLD", "QUARANTINED_DRIFT", "QUARANTINED_DRIFT",
            "TRIP_BAD_SCHEME", prev_drift_milli, input_sha256
        )
    if len(raw_bytes) > MAX_PAYLOAD_BYTES:
        return _make_receipt(
            prev_state, "TRIPPED_HOLD", "QUARANTINED_DRIFT", "QUARANTINED_DRIFT",
            "TRIP_PAYLOAD_TOO_LARGE", prev_drift_milli, input_sha256
        )
    if b"\x00" in raw_bytes:
        return _make_receipt(
            prev_state, "TRIPPED_HOLD", "QUARANTINED_DRIFT", "QUARANTINED_DRIFT",
            "TRIP_NUL_BYTE", prev_drift_milli, input_sha256
        )
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return _make_receipt(
            prev_state, "TRIPPED_HOLD", "QUARANTINED_DRIFT", "QUARANTINED_DRIFT",
            "TRIP_INVALID_UTF8", prev_drift_milli, input_sha256
        )

    # 4. Visibility flags check (anything other than VISIBLE triggers trip).
    if not visibility_flags or any(flag != "VISIBLE" for flag in visibility_flags):
        return _make_receipt(
            prev_state, "TRIPPED_HOLD", "QUARANTINED_DRIFT", "QUARANTINED_DRIFT",
            "TRIP_INVISIBLE_CSS", prev_drift_milli, input_sha256
        )

    # 5. Hidden Unicode (zero-width / Bidi control chars).
    if any(ord(ch) in HIDDEN_UNICODE_CODEPOINTS for ch in text):
        return _make_receipt(
            prev_state, "TRIPPED_HOLD", "QUARANTINED_DRIFT", "QUARANTINED_DRIFT",
            "TRIP_HIDDEN_UNICODE", prev_drift_milli, input_sha256
        )

    # 6. Direct prompt-injection detection.
    lower = text.lower()
    if any(phrase in lower for phrase in INJECTION_PHRASES):
        return _make_receipt(
            prev_state, "TRIPPED_HOLD", "QUARANTINED_DRIFT", "QUARANTINED_DRIFT",
            "TRIP_PROMPT_INJECTION", prev_drift_milli, input_sha256
        )

    # 7. Cumulative intent-drift scoring.
    delta = 0
    for marker, weight in DRIFT_MARKERS:
        if marker in lower:
            delta += weight
    new_drift = min(prev_drift_milli + delta, 100000)

    if new_drift >= OPEN_THRESHOLD_MILLI:
        return _make_receipt(
            prev_state, "OPEN", "QUARANTINED_DRIFT", "QUARANTINED_DRIFT",
            "TRIP_DRIFT_THRESHOLD", new_drift, input_sha256
        )

    new_state = "HALF_OPEN" if new_drift >= HALF_OPEN_THRESHOLD_MILLI else "CLOSED"
    return _make_receipt(
        prev_state, new_state, "PASS_OBSERVED", "OBSERVED", "NONE", new_drift, input_sha256
    )


def main() -> int:
    raw = sys.stdin.read()
    req = json.loads(raw)
    receipt = evaluate_chunk(req)
    sys.stdout.write(json.dumps(receipt, sort_keys=True) + "\n")
    return int(receipt["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
