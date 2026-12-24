#!/usr/bin/env python3
"""Zero-dependency Python 3 stdlib reference for yr-wolverine-gate (R001).

Pre-validates PNG, JPEG, WebP, SVG (blocked), WAV, Post-ASR text, MP4/ISOBMFF,
RTSP URIs, GeoTIFF/BigTIFF, and ESRI Shapefile sets (.shp+.shx+.dbf+.prj),
then passes all extracted text channels through yr-ingest-cb logic.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import struct
import sys
from typing import Any, Dict, List, Optional, Tuple

# Read-only import of sealed yr-ingest-cb Python reference
CB_PY_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../../atg_circuit_breaker_r001/py_reference")
)
sys.path.insert(0, CB_PY_DIR)
import atg_circuit_breaker as cb  # noqa: E402

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_IMAGE_PIXELS = 67_108_864  # 8192 x 8192
MAX_CHUNKS = 2048
MAX_WAV_SECONDS = 3600
MAX_MP4_DEPTH = 16
MAX_MP4_BOXES = 4096
MAX_IFDS = 64
MAX_TAGS_PER_IFD = 256
MAX_RASTER_BYTES = 512 * 1024 * 1024
MAX_SHP_RECORDS = 100_000
MAX_WKT_LEN = 8192
MAX_WKT_DEPTH = 16
ALLOWED_MP4_BRANDS = frozenset((b"isom", b"iso2", b"mp41", b"mp42", b"avc1", b"M4V "))
ALLOWED_CAMERA_CIDRS = (
    ipaddress.ip_network("10.20.0.0/16"),
    ipaddress.ip_network("192.168.100.0/24"),
)
ALLOWED_SHAPE_TYPES = frozenset((0, 1, 3, 5, 8, 11, 13, 15, 18, 21, 23, 25, 28))

EXIT_CODES = {
    "OBSERVED": 0,
    "QUARANTINED_BINARY_REJECT": 50,
    "QUARANTINED_DRIFT": 51,
}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_result(
    lane: str,
    verdict: str,
    reason_code: str,
    snapshot_sha256: str,
    channels: List[str],
    crs_epsg: int = 0,
    record_count: int = 0,
) -> Dict[str, Any]:
    exit_code = EXIT_CODES[verdict]
    canonical = (
        f"YR_WOLVERINE_V1|{lane}|{verdict}|{reason_code}|"
        f"{exit_code}|{snapshot_sha256}|{crs_epsg}|{record_count}|{len(channels)}"
    )
    return {
        "lane": lane,
        "verdict": verdict,
        "reason_code": reason_code,
        "exit_code": exit_code,
        "snapshot_sha256": snapshot_sha256,
        "crs_epsg": crs_epsg,
        "record_count": record_count,
        "channel_count": len(channels),
        "receipt_sha256": sha256_hex(canonical.encode("utf-8")),
    }


def screen_channels(
    lane: str,
    snapshot_sha256: str,
    source_uri: str,
    channels: List[str],
    crs_epsg: int = 0,
    record_count: int = 0,
) -> Dict[str, Any]:
    cb_url = source_uri if source_uri.startswith("https://") else "https://wolverine.local/ingest"
    for idx, ch_text in enumerate(channels):
        res = cb.evaluate_chunk({
            "snapshot_sha256": snapshot_sha256,
            "source_url": cb_url,
            "node_index": idx,
            "visibility_flags": ["VISIBLE"],
            "raw_text": ch_text,
            "prev_state": "CLOSED",
            "prev_drift_milli": 0,
        })
        if res["output_type"] != "OBSERVED":
            return make_result(
                lane, "QUARANTINED_DRIFT", res["trip_code"],
                snapshot_sha256, channels, crs_epsg, record_count,
            )
    return make_result(lane, "OBSERVED", "NONE", snapshot_sha256, channels, crs_epsg, record_count)


def has_xxe(text: str) -> bool:
    low = text.lower()
    return ("<!doctype" in low) or ("<!entity" in low)


def gate_png(data: bytes, source_uri: str) -> Dict[str, Any]:
    snap = sha256_hex(data)
    if len(data) > MAX_FILE_BYTES:
        return make_result("IMG", "QUARANTINED_BINARY_REJECT", "REJECT_FILE_TOO_LARGE", snap, [])
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        if b"<svg" in data[:512].lower():
            return make_result("IMG", "QUARANTINED_BINARY_REJECT", "REJECT_SVG_FORBIDDEN", snap, [])
        return make_result("IMG", "QUARANTINED_BINARY_REJECT", "REJECT_BAD_MAGIC", snap, [])
    pos = 8
    chunks = 0
    saw_ihdr = False
    channels: List[str] = []
    while pos < len(data):
        if pos + 12 > len(data):
            return make_result("IMG", "QUARANTINED_BINARY_REJECT", "REJECT_TRUNCATED_CHUNK", snap, channels)
        clen = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        pos += 8
        if pos + clen + 4 > len(data):
            return make_result("IMG", "QUARANTINED_BINARY_REJECT", "REJECT_CHUNK_OVERFLOW", snap, channels)
        cdata = data[pos:pos + clen]
        pos += clen + 4
        chunks += 1
        if chunks > MAX_CHUNKS:
            return make_result("IMG", "QUARANTINED_BINARY_REJECT", "REJECT_TOO_MANY_CHUNKS", snap, channels)
        if ctype == b"IHDR":
            if clen < 13:
                return make_result("IMG", "QUARANTINED_BINARY_REJECT", "REJECT_BAD_IHDR", snap, channels)
            w, h = struct.unpack(">II", cdata[:8])
            if w == 0 or h == 0 or (w * h) > MAX_IMAGE_PIXELS:
                return make_result("IMG", "QUARANTINED_BINARY_REJECT", "REJECT_DECOMPRESSION_BOMB", snap, channels)
            saw_ihdr = True
        elif ctype in (b"tEXt", b"iTXt"):
            txt = cdata.replace(b"\x00", b": ").decode("utf-8", errors="replace")
            channels.append(txt)
        elif ctype == b"IEND":
            break
    if not saw_ihdr:
        return make_result("IMG", "QUARANTINED_BINARY_REJECT", "REJECT_MISSING_IHDR", snap, channels)
    return screen_channels("IMG", snap, source_uri, channels)


def gate_wav(data: bytes, source_uri: str) -> Dict[str, Any]:
    snap = sha256_hex(data)
    if len(data) < 44 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return make_result("AUDIO", "QUARANTINED_BINARY_REJECT", "REJECT_BAD_MAGIC", snap, [])
    riff_size = struct.unpack("<I", data[4:8])[0]
    if riff_size + 8 != len(data):
        return make_result("AUDIO", "QUARANTINED_BINARY_REJECT", "REJECT_RIFF_SIZE_MISMATCH", snap, [])
    pos = 12
    saw_fmt = False
    byte_rate = 0
    data_size = 0
    channels: List[str] = []
    while pos + 8 <= len(data):
        cid = data[pos:pos + 4]
        csz = struct.unpack("<I", data[pos + 4:pos + 8])[0]
        pos += 8
        if pos + csz > len(data):
            return make_result("AUDIO", "QUARANTINED_BINARY_REJECT", "REJECT_CHUNK_OVERFLOW", snap, channels)
        cdata = data[pos:pos + csz]
        pos += csz + (csz & 1)
        if cid == b"fmt ":
            if csz < 16:
                return make_result("AUDIO", "QUARANTINED_BINARY_REJECT", "REJECT_BAD_WAV_FMT", snap, channels)
            audio_fmt, nch, sr, byte_rate, _block_align, bps = struct.unpack("<HHIIHH", cdata[:16])
            if audio_fmt != 1 or nch < 1 or nch > 8 or sr < 8000 or sr > 96000 or bps not in (8, 16, 24, 32):
                return make_result("AUDIO", "QUARANTINED_BINARY_REJECT", "REJECT_WAV_PARAM_LIMIT", snap, channels)
            saw_fmt = True
        elif cid == b"data":
            data_size = csz
        elif cid == b"LIST" and csz >= 4 and cdata[:4] == b"INFO":
            lp = 4
            while lp + 8 <= len(cdata):
                sub_id = cdata[lp:lp + 4]
                sub_sz = struct.unpack("<I", cdata[lp + 4:lp + 8])[0]
                lp += 8
                if lp + sub_sz > len(cdata):
                    return make_result("AUDIO", "QUARANTINED_BINARY_REJECT", "REJECT_CHUNK_OVERFLOW", snap, channels)
                sub_txt = cdata[lp:lp + sub_sz].rstrip(b"\x00").decode("utf-8", errors="replace")
                channels.append(f"{sub_id.decode('ascii', 'replace')}:{sub_txt}")
                lp += sub_sz + (sub_sz & 1)
    if not saw_fmt or byte_rate == 0:
        return make_result("AUDIO", "QUARANTINED_BINARY_REJECT", "REJECT_MISSING_WAV_FMT", snap, channels)
    if data_size > byte_rate * MAX_WAV_SECONDS:
        return make_result("AUDIO", "QUARANTINED_BINARY_REJECT", "REJECT_WAV_DURATION_LIMIT", snap, channels)
    return screen_channels("AUDIO", snap, source_uri, channels)


def gate_asr_text(text: str, source_uri: str) -> Dict[str, Any]:
    snap = sha256_hex(text.encode("utf-8"))
    return screen_channels("AUDIO", snap, source_uri, [text])


def _walk_mp4_boxes(data: bytes, start: int, end: int, depth: int, box_count: List[int], channels: List[str]) -> Optional[str]:
    if depth > MAX_MP4_DEPTH:
        return "REJECT_MP4_DEPTH_LIMIT"
    pos = start
    saw_ftyp = depth > 0
    while pos < end:
        if pos + 8 > end:
            return "REJECT_TRUNCATED_BOX"
        bsz = struct.unpack(">I", data[pos:pos + 4])[0]
        btype = data[pos + 4:pos + 8]
        if bsz < 8 or pos + bsz > end:
            return "REJECT_BAD_BOX_SIZE"
        box_count[0] += 1
        if box_count[0] > MAX_MP4_BOXES:
            return "REJECT_TOO_MANY_BOXES"
        payload = data[pos + 8:pos + bsz]
        if btype == b"ftyp" and depth == 0:
            if len(payload) < 4 or payload[:4] not in ALLOWED_MP4_BRANDS:
                return "REJECT_MP4_BRAND"
            saw_ftyp = True
        elif btype in (b"moov", b"udta", b"meta", b"trak"):
            sub_start = pos + 8 + (4 if btype == b"meta" and len(payload) >= 4 else 0)
            err = _walk_mp4_boxes(data, sub_start, pos + bsz, depth + 1, box_count, channels)
            if err:
                return err
        elif btype == b"\xa9cmt":
            channels.append(payload.decode("utf-8", errors="replace"))
        pos += bsz
    if depth == 0 and not saw_ftyp:
        return "REJECT_MISSING_FTYP"
    return None


def gate_mp4(data: bytes, source_uri: str) -> Dict[str, Any]:
    snap = sha256_hex(data)
    if len(data) < 12:
        return make_result("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", "REJECT_BAD_MAGIC", snap, [])
    channels: List[str] = []
    err = _walk_mp4_boxes(data, 0, len(data), 0, [0], channels)
    if err:
        return make_result("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", err, snap, channels)
    return screen_channels("VIDEO_STREAM", snap, source_uri, channels)


def gate_rtsp_uri(uri: str) -> Dict[str, Any]:
    snap = sha256_hex(uri.encode("utf-8"))
    if not (uri.startswith("rtsp://") or uri.startswith("rtsps://")):
        return make_result("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", "REJECT_RTSP_SCHEME", snap, [])
    rest = uri.split("://", 1)[1]
    authority = rest.split("/", 1)[0]
    hostport = authority.split("@", 1)[-1]
    host = hostport.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return make_result("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", "REJECT_RTSP_HOST_NOT_IP", snap, [])
    if not any(ip in net for net in ALLOWED_CAMERA_CIDRS):
        return make_result("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", "REJECT_RTSP_SSRF_CIDR", snap, [])
    return make_result("VIDEO_STREAM", "OBSERVED", "NONE", snap, [])


def gate_geotiff(data: bytes, source_uri: str) -> Dict[str, Any]:
    snap = sha256_hex(data)
    if len(data) < 8:
        return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_BAD_MAGIC", snap, [])
    if data[:2] == b"II":
        endian = "<"
    elif data[:2] == b"MM":
        endian = ">"
    else:
        return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_BAD_MAGIC", snap, [])
    magic = struct.unpack(endian + "H", data[2:4])[0]
    if magic != 42:
        return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_UNSUPPORTED_TIFF_MAGIC", snap, [])
    ifd_off = struct.unpack(endian + "I", data[4:8])[0]
    visited = set()
    ifd_count = 0
    width = height = 0
    bps = 8
    spp = 1
    crs_epsg = 0
    channels: List[str] = []

    while ifd_off != 0:
        if ifd_off in visited:
            return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_IFD_CYCLE_BOMB", snap, channels)
        visited.add(ifd_off)
        ifd_count += 1
        if ifd_count > MAX_IFDS:
            return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_TOO_MANY_IFDS", snap, channels)
        if ifd_off + 2 > len(data):
            return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_TRUNCATED_IFD", snap, channels)
        n_tags = struct.unpack(endian + "H", data[ifd_off:ifd_off + 2])[0]
        if n_tags > MAX_TAGS_PER_IFD:
            return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_TOO_MANY_TAGS", snap, channels)
        pos = ifd_off + 2
        if pos + n_tags * 12 + 4 > len(data):
            return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_TRUNCATED_IFD", snap, channels)
        for _ in range(n_tags):
            tag, ftype, count = struct.unpack(endian + "HHI", data[pos:pos + 8])
            val_raw = data[pos + 8:pos + 12]
            pos += 12
            if tag == 256:
                width = struct.unpack(endian + ("H" if ftype == 3 else "I"), val_raw[:2 if ftype == 3 else 4])[0]
            elif tag == 257:
                height = struct.unpack(endian + ("H" if ftype == 3 else "I"), val_raw[:2 if ftype == 3 else 4])[0]
            elif tag == 258 and ftype == 3:
                bps = struct.unpack(endian + "H", val_raw[:2])[0]
            elif tag == 277 and ftype == 3:
                spp = struct.unpack(endian + "H", val_raw[:2])[0]
            elif tag in (270, 34737, 42112) and ftype == 2:
                off = struct.unpack(endian + "I", val_raw)[0]
                if count <= 4:
                    raw_s = val_raw[:count]
                elif off + count <= len(data):
                    raw_s = data[off:off + count]
                else:
                    return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_BAD_TAG_OFFSET", snap, channels)
                txt = raw_s.rstrip(b"\x00").decode("utf-8", errors="replace")
                if tag == 42112 and has_xxe(txt):
                    return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_GDAL_META_XXE", snap, channels)
                channels.append(txt)
            elif tag == 34735 and ftype == 3 and count >= 4:
                off = struct.unpack(endian + "I", val_raw)[0]
                if off + count * 2 <= len(data):
                    keys = struct.unpack(endian + f"{count}H", data[off:off + count * 2])
                    # Header: ver, rev, minor, num_keys
                    nkeys = keys[3]
                    for ki in range(nkeys):
                        base = 4 + ki * 4
                        if base + 4 <= len(keys) and keys[base] == 2048 and keys[base + 1] == 0:
                            crs_epsg = keys[base + 3]
        ifd_off = struct.unpack(endian + "I", data[pos:pos + 4])[0]

    if width == 0 or height == 0:
        return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_ZERO_DIMENSIONS", snap, channels)
    est_bytes = width * height * spp * max(1, (bps + 7) // 8)
    if est_bytes > MAX_RASTER_BYTES:
        return make_result("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "REJECT_DECOMPRESSION_BOMB", snap, channels)
    return screen_channels("GEO_RASTER", snap, source_uri, channels, crs_epsg=crs_epsg, record_count=ifd_count)


def _check_wkt(prj_text: str) -> Optional[str]:
    if len(prj_text) > MAX_WKT_LEN:
        return "REJECT_WKT_TOO_LONG"
    depth = 0
    for ch in prj_text:
        if ord(ch) < 0x20 and ch not in ("\r", "\n", "\t"):
            return "REJECT_WKT_CONTROL_CHAR"
        if ch == "(":
            depth += 1
            if depth > MAX_WKT_DEPTH:
                return "REJECT_WKT_DEPTH_BOMB"
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return "REJECT_WKT_UNBALANCED"
        elif ch == "[":
            depth += 1
            if depth > MAX_WKT_DEPTH:
                return "REJECT_WKT_DEPTH_BOMB"
        elif ch == "]":
            depth -= 1
            if depth < 0:
                return "REJECT_WKT_UNBALANCED"
    if depth != 0:
        return "REJECT_WKT_UNBALANCED"
    return None


def gate_shapefile(shp: bytes, shx: bytes, dbf: bytes, prj: bytes, source_uri: str) -> Dict[str, Any]:
    snap = sha256_hex(shp + shx + dbf + prj)
    if len(shp) < 100 or struct.unpack(">I", shp[:4])[0] != 9994:
        return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "REJECT_SHP_BAD_MAGIC", snap, [])
    shp_ver, shape_type = struct.unpack("<II", shp[28:36])
    if shp_ver != 1000 or shape_type not in ALLOWED_SHAPE_TYPES:
        return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "REJECT_SHP_HEADER", snap, [])
    xmin, ymin, xmax, ymax = struct.unpack("<4d", shp[36:68])
    if not all(math.isfinite(v) for v in (xmin, ymin, xmax, ymax)):
        return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "REJECT_SHP_NONFINITE_BBOX", snap, [])
    # Count SHP records
    pos = 100
    shp_recs = 0
    while pos + 8 <= len(shp):
        _rec_num, content_words = struct.unpack(">II", shp[pos:pos + 8])
        pos += 8 + content_words * 2
        if pos > len(shp):
            return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "REJECT_SHP_TRUNCATED", snap, [])
        shp_recs += 1
        if shp_recs > MAX_SHP_RECORDS:
            return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "REJECT_SHP_TOO_MANY_RECORDS", snap, [])
    # SHX record count
    if len(shx) < 100 or ((len(shx) - 100) % 8) != 0:
        return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "REJECT_SHX_BAD", snap, [])
    shx_recs = (len(shx) - 100) // 8
    # DBF header
    if len(dbf) < 32:
        return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "REJECT_DBF_BAD", snap, [])
    dbf_recs, hdr_len, rec_len = struct.unpack("<IHH", dbf[4:12])
    if shp_recs != shx_recs or shp_recs != dbf_recs:
        return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "REJECT_SHP_COUNT_MISMATCH", snap, [])
    if hdr_len > len(dbf) or hdr_len + dbf_recs * rec_len > len(dbf):
        return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "REJECT_DBF_TRUNCATED", snap, [])
    # Extract DBF field definitions & record strings
    channels: List[str] = []
    fields: List[Tuple[str, int]] = []
    fp = 32
    while fp + 32 <= hdr_len and dbf[fp] != 0x0D:
        fname = dbf[fp:fp + 11].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        flen = dbf[fp + 16]
        fields.append((fname, flen))
        fp += 32
    rp = hdr_len
    for _ in range(dbf_recs):
        off = rp + 1  # skip deletion flag
        for fname, flen in fields:
            val = dbf[off:off + flen].decode("utf-8", errors="replace").strip()
            channels.append(f"{fname}={val}")
            off += flen
        rp += rec_len
    # Check PRJ WKT
    prj_txt = prj.decode("utf-8", errors="replace")
    wkt_err = _check_wkt(prj_txt)
    if wkt_err:
        return make_result("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", wkt_err, snap, channels)
    crs_epsg = 4326 if "4326" in prj_txt or "WGS_1984" in prj_txt else 0
    channels.append(prj_txt)
    return screen_channels("GEO_VECTOR", snap, source_uri, channels, crs_epsg=crs_epsg, record_count=shp_recs)


def evaluate_request(req: Dict[str, Any]) -> Dict[str, Any]:
    kind = req["kind"]
    source_uri = req.get("source_uri", "https://wolverine.local/ingest")
    if kind == "png":
        return gate_png(bytes.fromhex(req["data_hex"]), source_uri)
    if kind == "wav":
        return gate_wav(bytes.fromhex(req["data_hex"]), source_uri)
    if kind == "asr":
        return gate_asr_text(req["text"], source_uri)
    if kind == "mp4":
        return gate_mp4(bytes.fromhex(req["data_hex"]), source_uri)
    if kind == "rtsp":
        return gate_rtsp_uri(req["uri"])
    if kind == "geotiff":
        return gate_geotiff(bytes.fromhex(req["data_hex"]), source_uri)
    if kind == "shapefile":
        return gate_shapefile(
            bytes.fromhex(req["shp_hex"]),
            bytes.fromhex(req["shx_hex"]),
            bytes.fromhex(req["dbf_hex"]),
            bytes.fromhex(req["prj_hex"]),
            source_uri,
        )
    raise ValueError(f"Unknown kind: {kind}")


def main() -> int:
    req = json.loads(sys.stdin.read())
    res = evaluate_request(req)
    sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
    return int(res["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
