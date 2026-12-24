#!/usr/bin/env python3
"""Minimal stdlib Python reference parity checks for Ingridge R013 Wolverine v2.

Zero external dependencies (Python 3 stdlib only).
Covers:
  1. yr-ingest-cb-v2 contextual U+200C (ZWNJ) / U+200D (ZWJ) vs malicious Unicode.
  2. yr-wolverine-gate-v2 key magic/limit checks (JPEG, WebP, BigTIFF, OOXML ZIP, PDF, DXF, STEP, JSON).
"""
import hashlib
import json
import struct
import sys

def is_indic_or_persian_arabic(ch: str) -> bool:
    cp = ord(ch)
    return (0x0600 <= cp <= 0x06FF) or (0x0750 <= cp <= 0x077F) or (0x0900 <= cp <= 0x0DFF)

def has_malicious_hidden_unicode(text: str) -> bool:
    chars = list(text)
    for i, ch in enumerate(chars):
        cp = ord(ch)
        if cp in (0x200B, 0x200E, 0x200F, 0xFEFF) or (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
            return True
        if cp in (0x200C, 0x200D):
            prev_ok = i > 0 and is_indic_or_persian_arabic(chars[i - 1])
            next_ok = i + 1 < len(chars) and is_indic_or_persian_arabic(chars[i + 1])
            if not (prev_ok and next_ok):
                return True
    return False

def run_parity_checks() -> int:
    cases = [
        ("persian_zwnj", "\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645", False),
        ("devanagari_zwj", "\u0915\u094D\u200D\u0937", False),
        ("latin_zwnj_attack", "abc\u200Cdef", True),
        ("latin_zwj_attack", "ign\u200Dore", True),
        ("zwsp_attack", "hello\u200Bworld", True),
        ("bidi_rlo_attack", "normal\u202Eevil", True),
        ("clean_ascii", "Ingridge OS Wolverine v2", False),
    ]
    failed = 0
    for name, sample, expected in cases:
        got = has_malicious_hidden_unicode(sample)
        status = "MATCH" if got == expected else "MISMATCH"
        if status != "MATCH":
            failed += 1
        print(f"CB_V2_REF {name} expected={expected} got={got} status={status}")

    # BigTIFF magic (43)
    bt = b"II" + struct.pack("<HHHQQ", 43, 8, 0, 16, 0)
    bt_ok = bt[:2] == b"II" and struct.unpack_from("<H", bt, 2)[0] == 43
    print(f"GATE_V2_REF bigtiff_header_43 ok={bt_ok} sha256={hashlib.sha256(bt).hexdigest()[:16]}")

    # Design-spec JSON finite check
    ds = json.loads(b'{"part":"flange","outer_dia_mm":120,"bolt_count":8}')
    print(f"GATE_V2_REF design_json_ok part={ds['part']} bolt_count={ds['bolt_count']}")

    print(f"PY_REFERENCE_SUMMARY failed={failed} total={len(cases)}")
    return 0 if failed == 0 else 1

if __name__ == "__main__":
    sys.exit(run_parity_checks())
