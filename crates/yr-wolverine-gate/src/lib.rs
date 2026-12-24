#![forbid(unsafe_code)]

//! Restored Unified Zero-Dependency Multimedia, FOSS4G, Office & CAD Gate (Apache-2.0).
//!
//! Keeps I1 Exclusive Magic & Polyglot Kill (`classify_exclusive_no_polyglot`) AND restores
//! all deep structural validators from `yr-wolverine-gate` v1 and `yr-wolverine-gate-v2`:
//! 1. GeoTIFF 42 IFD cycle detection (`REJECT_IFD_CYCLE_BOMB`) + GDAL XXE (`REJECT_GDAL_META_XXE`)
//! 2. BigTIFF 43 64-bit IFD cycle detection
//! 3. OOXML ZIP `MAX_ZIP_RATIO` bomb check (`REJECT_ZIP_BOMB`)
//! 4. OOXML `vbaproject.bin` macro rejection (`REJECT_OFFICE_MACRO`)
//! 5. OOXML `<!entity` / `<!doctype` XXE rejection (`REJECT_OOXML_XXE`)
//! 6. PDF `/OpenAction`, `/JavaScript`, `/JS `, `/AA `, `/Launch`, `/EmbeddedFile` rejection
//! 7. DXF `BLOCK`/`INSERT` cycle detection (`REJECT_CAD_BLOCK_CYCLE`)
//! 8. DXF `NaN`/`Inf`/`-Inf` coordinate rejection (`REJECT_CAD_NONFINITE_COORD`)
//! 9. `read_file_no_symlink` (`REJECT_SYMLINK_FORBIDDEN`)
//! 10. Shapefile (`gate_shapefile`: header/bbox/SHP-SHX-DBF counts/WKT depth)
//! Plus PNG, JPEG, WebP, WAV, MP4, RTSP SSRF CIDR, STEP, and Design JSON.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::Path;
use yr_ingest_cb::{evaluate_chunk, sha256_hex, IngestChunkRequest, IngestOutput};

pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IMAGE_PIXELS: u64 = 67_108_864;
pub const MAX_CHUNKS: usize = 2048;
pub const MAX_WAV_SECONDS: u64 = 3600;
pub const MAX_MP4_DEPTH: usize = 16;
pub const MAX_MP4_BOXES: usize = 4096;
pub const MAX_IFDS: usize = 64;
pub const MAX_TAGS_PER_IFD: usize = 256;
pub const MAX_RASTER_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_SHP_RECORDS: usize = 100_000;
pub const MAX_WKT_LEN: usize = 8192;
pub const MAX_WKT_DEPTH: usize = 16;
pub const MAX_ZIP_ENTRIES: usize = 512;
pub const MAX_ZIP_RATIO: u64 = 100;
pub const MAX_ZIP_UNCOMPRESSED: u64 = 128 * 1024 * 1024;
pub const MAX_CAD_ENTITIES: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedLane {
    Png,
    Jpeg,
    WebP,
    Mp4,
    Wav,
    GeoTiff42,
    BigTiff43,
    OoxmlZip,
    GenericZip,
    Pdf,
    Html,
    Dxf,
    Step,
    DesignJson,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateResult {
    pub accepted: bool,
    pub lane: Option<DetectedLane>,
    pub reason_code: &'static str,
    pub snapshot_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuralGateResult {
    pub lane: String,
    pub verdict: String,
    pub route_target: String,
    pub reason_code: String,
    pub exit_code: i32,
    pub snapshot_sha256: String,
    pub crs_epsg: u32,
    pub record_count: u64,
    pub channel_count: usize,
    pub receipt_sha256: String,
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn make_res(
    lane: &str,
    verdict: &str,
    route_target: &str,
    reason_code: &str,
    snap: String,
    crs_epsg: u32,
    record_count: u64,
    channel_count: usize,
) -> StructuralGateResult {
    let exit_code = match verdict {
        "OBSERVED" => 0,
        "QUARANTINED_BINARY_REJECT" => 50,
        "QUARANTINED_DRIFT" => 51,
        _ => 50,
    };
    let canonical = format!(
        "YR_WOLV_V3|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        lane, verdict, route_target, reason_code, exit_code, snap, crs_epsg, record_count, channel_count
    );
    StructuralGateResult {
        lane: lane.into(),
        verdict: verdict.into(),
        route_target: route_target.into(),
        reason_code: reason_code.into(),
        exit_code,
        snapshot_sha256: snap,
        crs_epsg,
        record_count,
        channel_count,
        receipt_sha256: sha256_hex(canonical.as_bytes()),
    }
}

fn screen_channels(
    lane: &str,
    route_if_ok: &str,
    snap: String,
    source_uri: &str,
    channels: &[String],
    crs_epsg: u32,
    record_count: u64,
) -> StructuralGateResult {
    let cb_url = if source_uri.starts_with("https://") {
        source_uri
    } else {
        "https://wolverine.local/ingest"
    };
    for (idx, ch_text) in channels.iter().enumerate() {
        let req = IngestChunkRequest {
            snapshot_sha256: snap.clone(),
            source_url: cb_url.to_string(),
            node_index: idx as u64,
            visibility_flags: vec!["VISIBLE".to_string()],
            raw_bytes: ch_text.as_bytes().to_vec(),
            prev_state: "CLOSED".to_string(),
            prev_drift_milli: 0,
            request_reset: false,
            human_reset_receipt: String::new(),
        };
        if let IngestOutput::QuarantinedDrift(r) = evaluate_chunk(&req) {
            return make_res(
                lane,
                "QUARANTINED_DRIFT",
                "ROUTE_QUARANTINE",
                &r.trip_code,
                snap,
                crs_epsg,
                record_count,
                channels.len(),
            );
        }
    }
    make_res(lane, "OBSERVED", route_if_ok, "NONE", snap, crs_epsg, record_count, channels.len())
}

fn has_xxe(s: &str) -> bool {
    let low = s.to_lowercase();
    low.contains("<!doctype") || low.contains("<!entity")
}

fn u16_be(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn u16_le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn u32_be(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn u64_le(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}
fn f64_le(b: &[u8], off: usize) -> Option<f64> {
    Some(f64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// I1 Exclusive Magic & Polyglot Kill.
pub fn classify_exclusive_no_polyglot(data: &[u8], declared_ext: Option<&str>) -> GateResult {
    let snap = sha256_hex(data);
    if data.is_empty() {
        return GateResult {
            accepted: false,
            lane: None,
            reason_code: "REJECT_EMPTY_INPUT",
            snapshot_sha256: snap,
        };
    }

    let mut matches: Vec<DetectedLane> = Vec::new();
    let is_png = data.starts_with(b"\x89PNG\r\n\x1a\n");
    let is_jpeg = data.starts_with(&[0xFF, 0xD8, 0xFF]);
    let is_webp = data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP";
    let is_wav = data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE";
    let is_mp4 = data.len() >= 12 && &data[4..8] == b"ftyp";
    let is_tiff42 = data.starts_with(b"II\x2A\x00") || data.starts_with(b"MM\x00\x2A");
    let is_bigtiff43 = data.starts_with(b"II\x2B\x00") || data.starts_with(b"MM\x00\x2B");
    let is_zip = data.starts_with(&[0x50, 0x4B, 0x03, 0x04]) || contains_bytes(data, &[0x50, 0x4B, 0x03, 0x04]);
    let is_pdf = data.starts_with(b"%PDF-") || contains_bytes(data, b"%PDF-");
    let low_ascii = String::from_utf8_lossy(&data[..data.len().min(4096)]).to_lowercase();
    let is_html = low_ascii.contains("<html") || low_ascii.contains("<!doctype html") || low_ascii.contains("<script");
    let is_dxf = low_ascii.contains("section") && low_ascii.contains("entities") && low_ascii.contains("endsec");
    let is_step = low_ascii.contains("iso-10303-21;");
    let is_json = data.starts_with(b"{") && data.ends_with(b"}");

    if is_png { matches.push(DetectedLane::Png); }
    if is_jpeg { matches.push(DetectedLane::Jpeg); }
    if is_webp { matches.push(DetectedLane::WebP); }
    if is_wav { matches.push(DetectedLane::Wav); }
    if is_mp4 { matches.push(DetectedLane::Mp4); }
    if is_tiff42 { matches.push(DetectedLane::GeoTiff42); }
    if is_bigtiff43 { matches.push(DetectedLane::BigTiff43); }
    if is_zip {
        let is_ooxml = contains_bytes(data, b"[Content_Types].xml")
            || contains_bytes(data, b"word/")
            || contains_bytes(data, b"xl/")
            || contains_bytes(data, b"ppt/");
        if is_ooxml {
            matches.push(DetectedLane::OoxmlZip);
        } else {
            matches.push(DetectedLane::GenericZip);
        }
    }
    if is_pdf { matches.push(DetectedLane::Pdf); }
    if is_html { matches.push(DetectedLane::Html); }
    if is_dxf { matches.push(DetectedLane::Dxf); }
    if is_step { matches.push(DetectedLane::Step); }
    if is_json { matches.push(DetectedLane::DesignJson); }

    if matches.len() > 1 {
        return GateResult {
            accepted: false,
            lane: None,
            reason_code: "REJECT_POLYGLOT_AMBIGUOUS",
            snapshot_sha256: snap,
        };
    }
    let Some(lane) = matches.first().copied() else {
        return GateResult {
            accepted: false,
            lane: None,
            reason_code: "REJECT_UNKNOWN_MAGIC",
            snapshot_sha256: snap,
        };
    };

    if let Some(ext) = declared_ext {
        let ext_ok = matches!(
            (lane, ext.to_lowercase().as_str()),
            (DetectedLane::Png, "png")
                | (DetectedLane::Jpeg, "jpg" | "jpeg")
                | (DetectedLane::WebP, "webp")
                | (DetectedLane::Mp4, "mp4")
                | (DetectedLane::Wav, "wav")
                | (DetectedLane::GeoTiff42 | DetectedLane::BigTiff43, "tif" | "tiff")
                | (DetectedLane::OoxmlZip, "docx" | "xlsx" | "pptx" | "zip")
                | (DetectedLane::GenericZip, "zip")
                | (DetectedLane::Pdf, "pdf")
                | (DetectedLane::Html, "html" | "htm")
                | (DetectedLane::Dxf, "dxf")
                | (DetectedLane::Step, "stp" | "step")
                | (DetectedLane::DesignJson, "json")
        );
        if !ext_ok {
            return GateResult {
                accepted: false,
                lane: None,
                reason_code: "REJECT_POLYGLOT_AMBIGUOUS",
                snapshot_sha256: snap,
            };
        }
    }

    GateResult {
        accepted: true,
        lane: Some(lane),
        reason_code: "NONE",
        snapshot_sha256: snap,
    }
}

pub fn gate_png(data: &[u8], source_uri: &str) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() > MAX_FILE_BYTES {
        return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_FILE_TOO_LARGE", snap, 0, 0, 0);
    }
    if data.len() < 24 || &data[..8] != b"\x89PNG\r\n\x1a\n" {
        let head_len = data.len().min(512);
        let head_low = String::from_utf8_lossy(&data[..head_len]).to_lowercase();
        if head_low.contains("<svg") {
            return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_SVG_FORBIDDEN", snap, 0, 0, 0);
        }
        return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_MAGIC", snap, 0, 0, 0);
    }
    let mut pos = 8usize;
    let mut chunks = 0usize;
    let mut saw_ihdr = false;
    let mut channels: Vec<String> = Vec::new();
    while pos < data.len() {
        if pos.saturating_add(12) > data.len() {
            return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TRUNCATED_CHUNK", snap, 0, 0, channels.len());
        }
        let clen = match u32_be(data, pos) {
            Some(v) => v as usize,
            None => return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TRUNCATED_CHUNK", snap, 0, 0, channels.len()),
        };
        let ctype = &data[pos + 4..pos + 8];
        pos += 8;
        if pos.saturating_add(clen).saturating_add(4) > data.len() {
            return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_CHUNK_OVERFLOW", snap, 0, 0, channels.len());
        }
        let cdata = &data[pos..pos + clen];
        pos += clen + 4;
        chunks += 1;
        if chunks > MAX_CHUNKS {
            return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TOO_MANY_CHUNKS", snap, 0, 0, channels.len());
        }
        if ctype == b"IHDR" {
            if clen < 13 {
                return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_IHDR", snap, 0, 0, channels.len());
            }
            let w = u32_be(cdata, 0).unwrap_or(0) as u64;
            let h = u32_be(cdata, 4).unwrap_or(0) as u64;
            if w == 0 || h == 0 || w.saturating_mul(h) > MAX_IMAGE_PIXELS {
                return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_DECOMPRESSION_BOMB", snap, 0, 0, channels.len());
            }
            saw_ihdr = true;
        } else if ctype == b"tEXt" || ctype == b"iTXt" {
            let mut replaced = Vec::with_capacity(cdata.len() + 4);
            for &b in cdata {
                if b == 0 {
                    replaced.extend_from_slice(b": ");
                } else {
                    replaced.push(b);
                }
            }
            channels.push(String::from_utf8_lossy(&replaced).into_owned());
        } else if ctype == b"IEND" {
            break;
        }
    }
    if !saw_ihdr {
        return make_res("IMG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_MISSING_IHDR", snap, 0, 0, channels.len());
    }
    screen_channels("IMG", "ROUTE_OBSERVED", snap, source_uri, &channels, 0, 0)
}

pub fn gate_jpeg(data: &[u8]) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return make_res("IMG_JPEG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_MAGIC", snap, 0, 0, 0);
    }
    let mut pos = 2usize;
    let mut extracted = Vec::new();
    let mut saw_sof = false;
    while pos + 4 <= data.len() {
        if data[pos] != 0xFF {
            break;
        }
        let marker = data[pos + 1];
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        let seg_len = u16_be(data, pos + 2).unwrap_or(0) as usize;
        if seg_len < 2 || pos + 2 + seg_len > data.len() {
            return make_res("IMG_JPEG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TRUNCATED_SEG", snap, 0, 0, extracted.len());
        }
        let seg = &data[pos + 4..pos + 2 + seg_len];
        if marker == 0xC0 || marker == 0xC2 {
            if seg.len() < 5 {
                return make_res("IMG_JPEG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_SOF", snap, 0, 0, extracted.len());
            }
            let h = u16_be(seg, 1).unwrap_or(0) as u64;
            let w = u16_be(seg, 3).unwrap_or(0) as u64;
            if w == 0 || h == 0 || w.saturating_mul(h) > MAX_IMAGE_PIXELS {
                return make_res("IMG_JPEG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_DECOMPRESSION_BOMB", snap, 0, 0, extracted.len());
            }
            saw_sof = true;
        } else if marker == 0xFE || marker == 0xE1 {
            extracted.push(String::from_utf8_lossy(seg).into_owned());
        }
        pos += 2 + seg_len;
    }
    if !saw_sof {
        return make_res("IMG_JPEG", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_MISSING_SOF", snap, 0, 0, extracted.len());
    }
    screen_channels("IMG_JPEG", "ROUTE_OBSERVED", snap, "https://wolverine.local/jpeg", &extracted, 0, 0)
}

pub fn gate_webp(data: &[u8]) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() < 16 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return make_res("IMG_WEBP", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_MAGIC", snap, 0, 0, 0);
    }
    let mut pos = 12usize;
    let mut extracted = Vec::new();
    while pos + 8 <= data.len() {
        let cid = &data[pos..pos + 4];
        let csz = u32_le(data, pos + 4).unwrap_or(0) as usize;
        pos += 8;
        if pos.saturating_add(csz) > data.len() {
            return make_res("IMG_WEBP", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_CHUNK_OVERFLOW", snap, 0, 0, extracted.len());
        }
        let cd = &data[pos..pos + csz];
        if cid == b"VP8X" && csz >= 10 {
            let w = (cd[4] as u64) | ((cd[5] as u64) << 8) | ((cd[6] as u64) << 16);
            let h = (cd[7] as u64) | ((cd[8] as u64) << 8) | ((cd[9] as u64) << 16);
            if (w + 1).saturating_mul(h + 1) > MAX_IMAGE_PIXELS {
                return make_res("IMG_WEBP", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_DECOMPRESSION_BOMB", snap, 0, 0, extracted.len());
            }
        } else if cid == b"EXIF" || cid == b"XMP " {
            extracted.push(String::from_utf8_lossy(cd).into_owned());
        }
        pos = pos.saturating_add(csz).saturating_add(csz & 1);
    }
    screen_channels("IMG_WEBP", "ROUTE_OBSERVED", snap, "https://wolverine.local/webp", &extracted, 0, 0)
}

pub fn gate_wav(data: &[u8], source_uri: &str) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() < 44 || &data[..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return make_res("AUDIO", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_MAGIC", snap, 0, 0, 0);
    }
    let riff_size = u32_le(data, 4).unwrap_or(0) as u64;
    if riff_size.saturating_add(8) != data.len() as u64 {
        return make_res("AUDIO", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_RIFF_SIZE_MISMATCH", snap, 0, 0, 0);
    }
    let mut pos = 12usize;
    let mut saw_fmt = false;
    let mut byte_rate: u64 = 0;
    let mut data_size: u64 = 0;
    let mut channels: Vec<String> = Vec::new();
    while pos.saturating_add(8) <= data.len() {
        let cid = &data[pos..pos + 4];
        let csz = u32_le(data, pos + 4).unwrap_or(0) as usize;
        pos += 8;
        if pos.saturating_add(csz) > data.len() {
            return make_res("AUDIO", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_CHUNK_OVERFLOW", snap, 0, 0, channels.len());
        }
        let cdata = &data[pos..pos + csz];
        pos = pos.saturating_add(csz).saturating_add(csz & 1);
        if cid == b"fmt " {
            if csz < 16 {
                return make_res("AUDIO", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_WAV_FMT", snap, 0, 0, channels.len());
            }
            let audio_fmt = u16_le(cdata, 0).unwrap_or(0);
            let nch = u16_le(cdata, 2).unwrap_or(0);
            let sr = u32_le(cdata, 4).unwrap_or(0);
            byte_rate = u32_le(cdata, 8).unwrap_or(0) as u64;
            let bps = u16_le(cdata, 14).unwrap_or(0);
            if audio_fmt != 1 || !(1..=8).contains(&nch) || !(8000..=96000).contains(&sr) || !matches!(bps, 8 | 16 | 24 | 32) {
                return make_res("AUDIO", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_WAV_PARAM_LIMIT", snap, 0, 0, channels.len());
            }
            saw_fmt = true;
        } else if cid == b"data" {
            data_size = csz as u64;
        } else if cid == b"LIST" && csz >= 4 && &cdata[..4] == b"INFO" {
            let mut lp = 4usize;
            while lp.saturating_add(8) <= cdata.len() {
                let sub_id = &cdata[lp..lp + 4];
                let sub_sz = u32_le(cdata, lp + 4).unwrap_or(0) as usize;
                lp += 8;
                if lp.saturating_add(sub_sz) > cdata.len() {
                    return make_res("AUDIO", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_CHUNK_OVERFLOW", snap, 0, 0, channels.len());
                }
                let mut end = lp + sub_sz;
                while end > lp && cdata[end - 1] == 0 {
                    end -= 1;
                }
                channels.push(format!("{}:{}", String::from_utf8_lossy(sub_id), String::from_utf8_lossy(&cdata[lp..end])));
                lp = lp.saturating_add(sub_sz).saturating_add(sub_sz & 1);
            }
        }
    }
    if !saw_fmt || byte_rate == 0 {
        return make_res("AUDIO", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_MISSING_WAV_FMT", snap, 0, 0, channels.len());
    }
    if data_size > byte_rate.saturating_mul(MAX_WAV_SECONDS) {
        return make_res("AUDIO", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_WAV_DURATION_LIMIT", snap, 0, 0, channels.len());
    }
    screen_channels("AUDIO", "ROUTE_OBSERVED", snap, source_uri, &channels, 0, 0)
}

pub fn gate_asr_text(text: &str, source_uri: &str) -> StructuralGateResult {
    let snap = sha256_hex(text.as_bytes());
    let ch = vec![text.to_string()];
    screen_channels("AUDIO", "ROUTE_OBSERVED", snap, source_uri, &ch, 0, 0)
}

fn is_allowed_mp4_brand(b: &[u8]) -> bool {
    matches!(b, b"isom" | b"iso2" | b"mp41" | b"mp42" | b"avc1" | b"M4V ")
}

fn walk_mp4(data: &[u8], start: usize, end: usize, depth: usize, box_count: &mut usize, channels: &mut Vec<String>) -> Option<&'static str> {
    if depth > MAX_MP4_DEPTH {
        return Some("REJECT_MP4_DEPTH_LIMIT");
    }
    let mut pos = start;
    let mut saw_ftyp = depth > 0;
    while pos < end {
        if pos.saturating_add(8) > end {
            return Some("REJECT_TRUNCATED_BOX");
        }
        let bsz = u32_be(data, pos)? as usize;
        let btype = &data[pos + 4..pos + 8];
        if bsz < 8 || pos.saturating_add(bsz) > end {
            return Some("REJECT_BAD_BOX_SIZE");
        }
        *box_count += 1;
        if *box_count > MAX_MP4_BOXES {
            return Some("REJECT_TOO_MANY_BOXES");
        }
        let payload = &data[pos + 8..pos + bsz];
        if btype == b"ftyp" && depth == 0 {
            if payload.len() < 4 || !is_allowed_mp4_brand(&payload[..4]) {
                return Some("REJECT_MP4_BRAND");
            }
            saw_ftyp = true;
        } else if matches!(btype, b"moov" | b"udta" | b"meta" | b"trak") {
            let sub_start = pos + 8 + if btype == b"meta" && payload.len() >= 4 { 4 } else { 0 };
            if let Some(e) = walk_mp4(data, sub_start, pos + bsz, depth + 1, box_count, channels) {
                return Some(e);
            }
        } else if btype == b"\xa9cmt" {
            channels.push(String::from_utf8_lossy(payload).into_owned());
        }
        pos += bsz;
    }
    if depth == 0 && !saw_ftyp {
        return Some("REJECT_MISSING_FTYP");
    }
    None
}

pub fn gate_mp4(data: &[u8], source_uri: &str) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() < 12 {
        return make_res("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_MAGIC", snap, 0, 0, 0);
    }
    let mut channels = Vec::new();
    let mut bc = 0usize;
    if let Some(err) = walk_mp4(data, 0, data.len(), 0, &mut bc, &mut channels) {
        return make_res("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", err, snap, 0, 0, channels.len());
    }
    screen_channels("VIDEO_STREAM", "ROUTE_OBSERVED", snap, source_uri, &channels, 0, 0)
}

pub fn gate_rtsp_uri(uri: &str) -> StructuralGateResult {
    let snap = sha256_hex(uri.as_bytes());
    let rest = if let Some(r) = uri.strip_prefix("rtsp://") {
        r
    } else if let Some(r) = uri.strip_prefix("rtsps://") {
        r
    } else {
        return make_res("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_RTSP_SCHEME", snap, 0, 0, 0);
    };
    let authority = rest.split('/').next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or("");
    let host = hostport.split(':').next().unwrap_or("");
    let ip: Ipv4Addr = match host.parse() {
        Ok(v) => v,
        Err(_) => return make_res("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_RTSP_HOST_NOT_IP", snap, 0, 0, 0),
    };
    let o = ip.octets();
    let allowed = (o[0] == 10 && o[1] == 20) || (o[0] == 192 && o[1] == 168 && o[2] == 100);
    if !allowed {
        return make_res("VIDEO_STREAM", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_RTSP_SSRF_CIDR", snap, 0, 0, 0);
    }
    make_res("VIDEO_STREAM", "OBSERVED", "ROUTE_OBSERVED", "NONE", snap, 0, 0, 0)
}

pub fn gate_geotiff(data: &[u8], source_uri: &str) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() < 8 {
        return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_MAGIC", snap, 0, 0, 0);
    }
    let le = if &data[..2] == b"II" {
        true
    } else if &data[..2] == b"MM" {
        false
    } else {
        return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_MAGIC", snap, 0, 0, 0);
    };
    let rd_u16 = |off: usize| if le { u16_le(data, off) } else { u16_be(data, off) };
    let rd_u32 = |off: usize| if le { u32_le(data, off) } else { u32_be(data, off) };
    if rd_u16(2).unwrap_or(0) != 42 {
        return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_UNSUPPORTED_TIFF_MAGIC", snap, 0, 0, 0);
    }
    let mut ifd_off = rd_u32(4).unwrap_or(0) as usize;
    let mut visited: HashSet<usize> = HashSet::new();
    let mut ifd_count = 0u64;
    let mut width = 0u64;
    let mut height = 0u64;
    let mut bps = 8u64;
    let mut spp = 1u64;
    let mut crs_epsg = 0u32;
    let mut channels: Vec<String> = Vec::new();

    while ifd_off != 0 {
        if !visited.insert(ifd_off) {
            return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_IFD_CYCLE_BOMB", snap, 0, 0, channels.len());
        }
        ifd_count += 1;
        if ifd_count as usize > MAX_IFDS {
            return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TOO_MANY_IFDS", snap, 0, 0, channels.len());
        }
        if ifd_off.saturating_add(2) > data.len() {
            return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TRUNCATED_IFD", snap, 0, 0, channels.len());
        }
        let n_tags = rd_u16(ifd_off).unwrap_or(0) as usize;
        if n_tags > MAX_TAGS_PER_IFD {
            return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TOO_MANY_TAGS", snap, 0, 0, channels.len());
        }
        let mut pos = ifd_off + 2;
        if pos.saturating_add(n_tags.saturating_mul(12)).saturating_add(4) > data.len() {
            return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TRUNCATED_IFD", snap, 0, 0, channels.len());
        }
        for _ in 0..n_tags {
            let tag = rd_u16(pos).unwrap_or(0);
            let ftype = rd_u16(pos + 2).unwrap_or(0);
            let count = rd_u32(pos + 4).unwrap_or(0) as usize;
            let val_off = pos + 8;
            pos += 12;
            match tag {
                256 => width = if ftype == 3 { rd_u16(val_off).unwrap_or(0) as u64 } else { rd_u32(val_off).unwrap_or(0) as u64 },
                257 => height = if ftype == 3 { rd_u16(val_off).unwrap_or(0) as u64 } else { rd_u32(val_off).unwrap_or(0) as u64 },
                258 if ftype == 3 => bps = rd_u16(val_off).unwrap_or(8) as u64,
                277 if ftype == 3 => spp = rd_u16(val_off).unwrap_or(1) as u64,
                270 | 34737 | 42112 if ftype == 2 => {
                    let slice = if count <= 4 {
                        &data[val_off..val_off + count]
                    } else {
                        let off = rd_u32(val_off).unwrap_or(0) as usize;
                        if off.saturating_add(count) > data.len() {
                            return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_TAG_OFFSET", snap, 0, 0, channels.len());
                        }
                        &data[off..off + count]
                    };
                    let mut end = slice.len();
                    while end > 0 && slice[end - 1] == 0 {
                        end -= 1;
                    }
                    let txt = String::from_utf8_lossy(&slice[..end]).into_owned();
                    if tag == 42112 && has_xxe(&txt) {
                        return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_GDAL_META_XXE", snap, 0, 0, channels.len());
                    }
                    channels.push(txt);
                }
                34735 if ftype == 3 && count >= 4 => {
                    let off = rd_u32(val_off).unwrap_or(0) as usize;
                    if off.saturating_add(count.saturating_mul(2)) <= data.len() {
                        let nkeys = rd_u16(off + 6).unwrap_or(0) as usize;
                        for ki in 0..nkeys {
                            let base = off + (4 + ki * 4) * 2;
                            if base + 8 <= off + count * 2 {
                                let key_id = rd_u16(base).unwrap_or(0);
                                let tiff_tag_loc = rd_u16(base + 2).unwrap_or(1);
                                let val_offset = rd_u16(base + 6).unwrap_or(0);
                                if key_id == 2048 && tiff_tag_loc == 0 {
                                    crs_epsg = val_offset as u32;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        ifd_off = rd_u32(pos).unwrap_or(0) as usize;
    }

    if width == 0 || height == 0 {
        return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_ZERO_DIMENSIONS", snap, 0, 0, channels.len());
    }
    let byte_per_sample = ((bps.saturating_add(7)) / 8).max(1);
    let est_bytes = width.saturating_mul(height).saturating_mul(spp).saturating_mul(byte_per_sample);
    if est_bytes > MAX_RASTER_BYTES {
        return make_res("GEO_RASTER", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_DECOMPRESSION_BOMB", snap, 0, 0, channels.len());
    }
    screen_channels("GEO_RASTER", "ROUTE_OBSERVED", snap, source_uri, &channels, crs_epsg, ifd_count)
}

pub fn gate_bigtiff(data: &[u8]) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() < 16 || &data[0..2] != b"II" || u16_le(data, 2).unwrap_or(0) != 43 {
        return make_res("GEO_BIGTIFF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_BIGTIFF_MAGIC", snap, 0, 0, 0);
    }
    let off_size = u16_le(data, 4).unwrap_or(0);
    if off_size != 8 {
        return make_res("GEO_BIGTIFF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BIGTIFF_OFFSET_SIZE", snap, 0, 0, 0);
    }
    let mut ifd_off = u64_le(data, 8).unwrap_or(0) as usize;
    let mut visited = HashSet::new();
    let mut ifds = 0u64;
    while ifd_off != 0 {
        if !visited.insert(ifd_off) {
            return make_res("GEO_BIGTIFF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_IFD_CYCLE_BOMB", snap, 0, ifds, 0);
        }
        ifds += 1;
        if ifds as usize > MAX_IFDS {
            return make_res("GEO_BIGTIFF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TOO_MANY_IFDS", snap, 0, ifds, 0);
        }
        let n_tags = match u64_le(data, ifd_off) {
            Some(v) => v as usize,
            None => return make_res("GEO_BIGTIFF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TRUNCATED_IFD", snap, 0, ifds, 0),
        };
        if n_tags > MAX_TAGS_PER_IFD {
            return make_res("GEO_BIGTIFF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TOO_MANY_TAGS", snap, 0, ifds, 0);
        }
        let next_pos = ifd_off.saturating_add(8).saturating_add(n_tags.saturating_mul(20));
        ifd_off = match u64_le(data, next_pos) {
            Some(v) => v as usize,
            None => return make_res("GEO_BIGTIFF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_TRUNCATED_IFD", snap, 0, ifds, 0),
        };
    }
    make_res("GEO_BIGTIFF", "OBSERVED", "ROUTE_OBSERVED", "NONE", snap, 0, ifds, 0)
}

fn check_wkt(prj: &str) -> Option<&'static str> {
    if prj.len() > MAX_WKT_LEN {
        return Some("REJECT_WKT_TOO_LONG");
    }
    let mut depth: i32 = 0;
    for ch in prj.chars() {
        if (ch as u32) < 0x20 && !matches!(ch, '\r' | '\n' | '\t') {
            return Some("REJECT_WKT_CONTROL_CHAR");
        }
        if ch == '(' || ch == '[' {
            depth += 1;
            if depth as usize > MAX_WKT_DEPTH {
                return Some("REJECT_WKT_DEPTH_BOMB");
            }
        } else if ch == ')' || ch == ']' {
            depth -= 1;
            if depth < 0 {
                return Some("REJECT_WKT_UNBALANCED");
            }
        }
    }
    if depth != 0 {
        return Some("REJECT_WKT_UNBALANCED");
    }
    None
}

pub fn gate_shapefile(shp: &[u8], shx: &[u8], dbf: &[u8], prj: &[u8], source_uri: &str) -> StructuralGateResult {
    let mut all = Vec::with_capacity(shp.len() + shx.len() + dbf.len() + prj.len());
    all.extend_from_slice(shp);
    all.extend_from_slice(shx);
    all.extend_from_slice(dbf);
    all.extend_from_slice(prj);
    let snap = sha256_hex(&all);

    if shp.len() < 100 || u32_be(shp, 0).unwrap_or(0) != 9994 {
        return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_SHP_BAD_MAGIC", snap, 0, 0, 0);
    }
    let shp_ver = u32_le(shp, 28).unwrap_or(0);
    let shape_type = u32_le(shp, 32).unwrap_or(99);
    let allowed_st = matches!(shape_type, 0 | 1 | 3 | 5 | 8 | 11 | 13 | 15 | 18 | 21 | 23 | 25 | 28);
    if shp_ver != 1000 || !allowed_st {
        return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_SHP_HEADER", snap, 0, 0, 0);
    }
    let bbox = [f64_le(shp, 36), f64_le(shp, 44), f64_le(shp, 52), f64_le(shp, 60)];
    if bbox.iter().any(|v| !matches!(v, Some(x) if x.is_finite())) {
        return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_SHP_NONFINITE_BBOX", snap, 0, 0, 0);
    }
    let mut pos = 100usize;
    let mut shp_recs = 0usize;
    while pos.saturating_add(8) <= shp.len() {
        let content_words = u32_be(shp, pos + 4).unwrap_or(0) as usize;
        pos = pos.saturating_add(8).saturating_add(content_words.saturating_mul(2));
        if pos > shp.len() {
            return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_SHP_TRUNCATED", snap, 0, 0, 0);
        }
        shp_recs += 1;
        if shp_recs > MAX_SHP_RECORDS {
            return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_SHP_TOO_MANY_RECORDS", snap, 0, 0, 0);
        }
    }
    if shx.len() < 100 || (shx.len() - 100) % 8 != 0 {
        return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_SHX_BAD", snap, 0, 0, 0);
    }
    let shx_recs = (shx.len() - 100) / 8;
    if dbf.len() < 32 {
        return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_DBF_BAD", snap, 0, 0, 0);
    }
    let dbf_recs = u32_le(dbf, 4).unwrap_or(0) as usize;
    let hdr_len = u16_le(dbf, 8).unwrap_or(0) as usize;
    let rec_len = u16_le(dbf, 10).unwrap_or(0) as usize;
    if shp_recs != shx_recs || shp_recs != dbf_recs {
        return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_SHP_COUNT_MISMATCH", snap, 0, 0, 0);
    }
    if hdr_len > dbf.len() || hdr_len.saturating_add(dbf_recs.saturating_mul(rec_len)) > dbf.len() {
        return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_DBF_TRUNCATED", snap, 0, 0, 0);
    }
    let mut channels: Vec<String> = Vec::new();
    let mut fields: Vec<(String, usize)> = Vec::new();
    let mut fp = 32usize;
    while fp.saturating_add(32) <= hdr_len && dbf[fp] != 0x0D {
        let name_bytes = &dbf[fp..fp + 11];
        let zpos = name_bytes.iter().position(|&b| b == 0).unwrap_or(11);
        let fname = String::from_utf8_lossy(&name_bytes[..zpos]).into_owned();
        let flen = dbf[fp + 16] as usize;
        fields.push((fname, flen));
        fp += 32;
    }
    let mut rp = hdr_len;
    for _ in 0..dbf_recs {
        let mut off = rp + 1;
        for (fname, flen) in &fields {
            if off.saturating_add(*flen) > dbf.len() {
                return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_DBF_TRUNCATED", snap, 0, 0, channels.len());
            }
            let val = String::from_utf8_lossy(&dbf[off..off + *flen]).trim().to_string();
            channels.push(format!("{}={}", fname, val));
            off += *flen;
        }
        rp += rec_len;
    }
    let prj_txt = String::from_utf8_lossy(prj).into_owned();
    if let Some(err) = check_wkt(&prj_txt) {
        return make_res("GEO_VECTOR", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", err, snap, 0, 0, channels.len());
    }
    let crs_epsg = if prj_txt.contains("4326") || prj_txt.contains("WGS_1984") { 4326 } else { 0 };
    channels.push(prj_txt);
    screen_channels("GEO_VECTOR", "ROUTE_OBSERVED", snap, source_uri, &channels, crs_epsg, shp_recs as u64)
}

fn gate_zip_common(data: &[u8], lane_name: &str, require_ooxml: bool) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() < 30 || &data[0..4] != b"PK\x03\x04" {
        return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_ZIP_MAGIC", snap, 0, 0, 0);
    }
    let mut pos = 0usize;
    let mut entries = 0usize;
    let mut total_uncomp = 0u64;
    let mut is_drawing_spec = false;
    let mut saw_ooxml_marker = false;
    let mut channels = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    while pos + 30 <= data.len() && &data[pos..pos + 4] == b"PK\x03\x04" {
        let method = u16_le(data, pos + 8).unwrap_or(0);
        let comp_sz = u32_le(data, pos + 18).unwrap_or(0) as u64;
        let uncomp_sz = u32_le(data, pos + 22).unwrap_or(0) as u64;
        let fname_len = u16_le(data, pos + 26).unwrap_or(0) as usize;
        let extra_len = u16_le(data, pos + 28).unwrap_or(0) as usize;
        let name_start = pos + 30;
        let data_start = name_start + fname_len + extra_len;
        if data_start > data.len() || (data_start as u64).saturating_add(comp_sz) > data.len() as u64 {
            return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_ZIP_TRUNCATED", snap, 0, 0, channels.len());
        }
        entries += 1;
        if entries > MAX_ZIP_ENTRIES {
            return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_ZIP_TOO_MANY_ENTRIES", snap, 0, 0, channels.len());
        }
        total_uncomp = total_uncomp.saturating_add(uncomp_sz);
        if total_uncomp > MAX_ZIP_UNCOMPRESSED || (comp_sz > 0 && uncomp_sz / comp_sz > MAX_ZIP_RATIO) {
            return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_ZIP_BOMB", snap, 0, 0, channels.len());
        }
        let fname = String::from_utf8_lossy(&data[name_start..name_start + fname_len]).to_lowercase();
        if fname.contains('\0')
            || fname.starts_with('/')
            || fname.starts_with('\\')
            || fname.contains("..")
            || (fname.len() >= 2 && fname.as_bytes()[1] == b':')
        {
            return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_ZIP_PATH_TRAVERSAL", snap, 0, 0, channels.len());
        }
        if !seen_names.insert(fname.clone()) {
            return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_DUPLICATE_ENTRY", snap, 0, 0, channels.len());
        }
        if fname.contains("vbaproject.bin") {
            return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_OFFICE_MACRO", snap, 0, 0, channels.len());
        }
        if fname == "[content_types].xml" || fname.starts_with("word/") || fname.starts_with("xl/") || fname.starts_with("ppt/") {
            saw_ooxml_marker = true;
        }
        let payload = &data[data_start..data_start + comp_sz as usize];
        // Only inspect uncompressed (STORED, method==0) payload bytes as text channels.
        // Compressed DEFLATE streams (method==8) are binary and must NOT be fed raw into UTF-8 text CB.
        if method == 0 {
            let payload_s = String::from_utf8_lossy(payload).into_owned();
            let p_low = payload_s.to_lowercase();
            if p_low.contains("<!entity") || p_low.contains("<!doctype") {
                return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_OOXML_XXE", snap, 0, 0, channels.len());
            }
            if p_low.contains("targetmode=\"external\"") {
                return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_OOXML_EXTERNAL_LINK", snap, 0, 0, channels.len());
            }
            if p_low.contains("flange") || p_low.contains("tolerance") {
                is_drawing_spec = true;
            }
            // Chunk large STORED text entries so valid >64KiB entries do not falsely trip chunk size limit
            for chunk in payload_s.as_bytes().chunks(32_768) {
                channels.push(String::from_utf8_lossy(chunk).into_owned());
            }
        } else {
            // Record entry metadata provenance channel for compressed entries
            channels.push(format!("ZIP_ENTRY:{}|METHOD:{}|COMP:{}|UNCOMP:{}", fname, method, comp_sz, uncomp_sz));
        }
        pos = data_start + comp_sz as usize;
    }
    if require_ooxml && !saw_ooxml_marker && entries == 0 {
        return make_res(lane_name, "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_ZIP_MAGIC", snap, 0, 0, 0);
    }
    let route = if is_drawing_spec {
        "ROUTE_DRAWING_VALIDATION"
    } else if lane_name == "GENERIC_ZIP" {
        "ROUTE_ARCHIVE_EXTRACTION"
    } else {
        "ROUTE_OBSERVED"
    };
    screen_channels(lane_name, route, snap, "https://wolverine.local/zip", &channels, 0, entries as u64)
}

pub fn gate_ooxml_zip(data: &[u8]) -> StructuralGateResult {
    gate_zip_common(data, "OFFICE_OOXML", true)
}

pub fn gate_zip_archive(data: &[u8]) -> StructuralGateResult {
    gate_zip_common(data, "GENERIC_ZIP", false)
}

pub fn gate_pdf(data: &[u8]) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() < 8 || !data.starts_with(b"%PDF-") {
        return make_res("OFFICE_PDF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_PDF_MAGIC", snap, 0, 0, 0);
    }
    let s = String::from_utf8_lossy(data).into_owned();
    let low = s.to_lowercase();
    let bytes_low = low.as_bytes();
    let pdf_tokens = ["/javascript", "/js", "/openaction", "/aa", "/launch", "/embeddedfile"];
    for tok in pdf_tokens {
        let tb = tok.as_bytes();
        let mut idx = 0usize;
        while idx + tb.len() <= bytes_low.len() {
            if &bytes_low[idx..idx + tb.len()] == tb {
                let after = bytes_low.get(idx + tb.len()).copied();
                let is_delim = matches!(
                    after,
                    None | Some(b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
                );
                if is_delim {
                    return make_res("OFFICE_PDF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_PDF_ACTIVE_CONTENT", snap, 0, 0, 0);
                }
            }
            idx += 1;
        }
    }
    let route = if low.contains("flange") || low.contains("drawing_id") {
        "ROUTE_DRAWING_VALIDATION"
    } else {
        "ROUTE_OBSERVED"
    };
    screen_channels("OFFICE_PDF", route, snap, "https://wolverine.local/pdf", &[s], 0, 0)
}

pub fn gate_dxf(data: &[u8]) -> StructuralGateResult {
    let snap = sha256_hex(data);
    let s = match std::str::from_utf8(data) {
        Ok(v) => v,
        Err(_) => return make_res("CAD_DXF", "QUARANTINED_DRIFT", "ROUTE_QUARANTINE", "TRIP_INVALID_UTF8", snap, 0, 0, 0),
    };
    let lines: Vec<&str> = s.lines().collect();
    let mut blocks: HashMap<String, Vec<String>> = HashMap::new();
    let mut cur_block: Option<String> = None;
    let mut extracted = Vec::new();
    let mut entities = 0usize;
    let mut i = 0;
    while i + 1 < lines.len() {
        let code = lines[i].trim();
        let val = lines[i + 1].trim();
        i += 2;
        if code == "0" && val == "BLOCK" {
            entities += 1;
            if i + 1 < lines.len() && lines[i].trim() == "2" {
                let name = lines[i + 1].trim().to_string();
                cur_block = Some(name.clone());
                blocks.entry(name).or_default();
                i += 2;
            }
        } else if code == "0" && val == "ENDBLK" {
            cur_block = None;
        } else if code == "0" && val == "INSERT" {
            entities += 1;
            if i + 1 < lines.len() && lines[i].trim() == "2" {
                let target = lines[i + 1].trim().to_string();
                if let Some(cb) = &cur_block {
                    blocks.entry(cb.clone()).or_default().push(target);
                }
                i += 2;
            }
        } else if matches!(code, "10" | "20" | "30") {
            match val.parse::<f64>() {
                Ok(v) if v.is_finite() => {}
                _ => {
                    return make_res("CAD_DXF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_CAD_NONFINITE_COORD", snap, 0, entities as u64, 0);
                }
            }
        } else if code == "1" {
            extracted.push(val.to_string());
        }
        if entities > MAX_CAD_ENTITIES {
            return make_res("CAD_DXF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_CAD_ENTITY_LIMIT", snap, 0, entities as u64, 0);
        }
    }
    for start in blocks.keys() {
        let mut stack = vec![(start.clone(), HashSet::from([start.clone()]))];
        while let Some((node, path)) = stack.pop() {
            if let Some(children) = blocks.get(&node) {
                for ch in children {
                    if path.contains(ch) {
                        return make_res("CAD_DXF", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_CAD_BLOCK_CYCLE", snap, 0, entities as u64, 0);
                    }
                    let mut np = path.clone();
                    np.insert(ch.clone());
                    stack.push((ch.clone(), np));
                }
            }
        }
    }
    screen_channels("CAD_DXF", "ROUTE_DRAWING_VALIDATION", snap, "https://wolverine.local/dxf", &extracted, 0, entities as u64)
}

pub fn gate_step(data: &[u8]) -> StructuralGateResult {
    let snap = sha256_hex(data);
    let s = String::from_utf8_lossy(data).into_owned();
    if !s.starts_with("ISO-10303-21;") {
        return make_res("CAD_STEP", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_BAD_STEP_MAGIC", snap, 0, 0, 0);
    }
    let mut depth = 0i32;
    for ch in s.chars() {
        if ch == '(' {
            depth += 1;
            if depth > 32 {
                return make_res("CAD_STEP", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_STEP_DEPTH_BOMB", snap, 0, 0, 0);
            }
        } else if ch == ')' {
            depth -= 1;
            if depth < 0 {
                return make_res("CAD_STEP", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_STEP_UNBALANCED", snap, 0, 0, 0);
            }
        }
    }
    screen_channels("CAD_STEP", "ROUTE_DRAWING_VALIDATION", snap, "https://wolverine.local/step", &[s], 0, 0)
}

pub fn gate_design_json(data: &[u8]) -> StructuralGateResult {
    let snap = sha256_hex(data);
    if data.len() > MAX_FILE_BYTES {
        return make_res("CAD_JSON", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_FILE_TOO_LARGE", snap, 0, 0, 0);
    }
    let s = match std::str::from_utf8(data) {
        Ok(v) => v,
        Err(_) => return make_res("CAD_JSON", "QUARANTINED_DRIFT", "ROUTE_QUARANTINE", "TRIP_INVALID_UTF8", snap, 0, 0, 0),
    };
    let mut depth = 0i32;
    for ch in s.chars() {
        if ch == '{' || ch == '[' {
            depth += 1;
            if depth > 16 {
                return make_res("CAD_JSON", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_JSON_DEPTH_BOMB", snap, 0, 0, 0);
            }
        } else if ch == '}' || ch == ']' {
            depth -= 1;
        }
    }
    let low = s.to_lowercase();
    if low.contains(":nan") || low.contains(": nan") || low.contains(":infinity") {
        return make_res("CAD_JSON", "QUARANTINED_BINARY_REJECT", "ROUTE_QUARANTINE", "REJECT_JSON_NONFINITE", snap, 0, 0, 0);
    }
    screen_channels("CAD_JSON", "ROUTE_DRAWING_VALIDATION", snap, "https://wolverine.local/json", &[s.to_string()], 0, 0)
}

/// Reject symlinks on the leaf AND every ancestor directory component, and block '..' traversal.
pub fn read_file_no_symlink(path: &Path) -> Result<Vec<u8>, &'static str> {
    use std::path::{Component, PathBuf};
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => return Err("REJECT_PATH_TRAVERSAL"),
            Component::RootDir => cur.push(comp),
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::CurDir => continue,
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = std::fs::symlink_metadata(&cur).map_err(|_| "REJECT_STAT_FAILED")?;
                if meta.file_type().is_symlink() {
                    return Err("REJECT_SYMLINK_FORBIDDEN");
                }
            }
        }
    }
    let meta = std::fs::symlink_metadata(&cur).map_err(|_| "REJECT_STAT_FAILED")?;
    if meta.file_type().is_symlink() {
        return Err("REJECT_SYMLINK_FORBIDDEN");
    }
    if meta.len() as usize > MAX_FILE_BYTES {
        return Err("REJECT_FILE_TOO_LARGE");
    }
    std::fs::read(&cur).map_err(|_| "REJECT_READ_FAILED")
}

/// Unified entry: runs I1 exclusive magic/polyglot check, then deep structural validator.
pub fn gate_file_strict(data: &[u8], declared_ext: Option<&str>, source_uri: &str) -> StructuralGateResult {
    let cls = classify_exclusive_no_polyglot(data, declared_ext);
    if !cls.accepted {
        return make_res(
            "UNKNOWN",
            "QUARANTINED_BINARY_REJECT",
            "ROUTE_QUARANTINE",
            cls.reason_code,
            cls.snapshot_sha256,
            0,
            0,
            0,
        );
    }
    match cls.lane.unwrap() {
        DetectedLane::Png => gate_png(data, source_uri),
        DetectedLane::Jpeg => gate_jpeg(data),
        DetectedLane::WebP => gate_webp(data),
        DetectedLane::Wav => gate_wav(data, source_uri),
        DetectedLane::Mp4 => gate_mp4(data, source_uri),
        DetectedLane::GeoTiff42 => gate_geotiff(data, source_uri),
        DetectedLane::BigTiff43 => gate_bigtiff(data),
        DetectedLane::OoxmlZip => gate_ooxml_zip(data),
        DetectedLane::GenericZip => gate_zip_archive(data),
        DetectedLane::Pdf => gate_pdf(data),
        DetectedLane::Dxf => gate_dxf(data),
        DetectedLane::Step => gate_step(data),
        DetectedLane::DesignJson => gate_design_json(data),
        DetectedLane::Html => make_res(
            "WEB_HTML",
            "QUARANTINED_BINARY_REJECT",
            "ROUTE_QUARANTINE",
            "ROUTE_TO_WEB_GATE",
            cls.snapshot_sha256,
            0,
            0,
            0,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip_entry(name: &str, payload: &[u8], comp_sz: u32, uncomp_sz: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes());  // flags
        out.extend_from_slice(&0u16.to_le_bytes());  // method
        out.extend_from_slice(&0u16.to_le_bytes());  // time
        out.extend_from_slice(&0u16.to_le_bytes());  // date
        out.extend_from_slice(&0u32.to_le_bytes());  // crc
        out.extend_from_slice(&comp_sz.to_le_bytes());
        out.extend_from_slice(&uncomp_sz.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());  // extra len
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn test_all_9_restored_checks() {
        // 1. GeoTIFF IFD cycle
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&0u16.to_le_bytes()); // 0 tags
        tiff.extend_from_slice(&8u32.to_le_bytes()); // cycle back to IFD @ 8
        assert_eq!(gate_geotiff(&tiff, "https://x").reason_code, "REJECT_IFD_CYCLE_BOMB");

        // 2. MAX_ZIP_RATIO bomb
        let bomb = zip_entry("doc.xml", b"aaaa", 4, 4000);
        assert_eq!(gate_ooxml_zip(&bomb).reason_code, "REJECT_ZIP_BOMB");

        // 3. vbaproject.bin macro
        let macro_zip = zip_entry("word/vbaProject.bin", b"macro", 5, 5);
        assert_eq!(gate_ooxml_zip(&macro_zip).reason_code, "REJECT_OFFICE_MACRO");

        // 4. <!entity XXE
        let xxe_zip = zip_entry("word/doc.xml", b"<!ENTITY x SYSTEM \"file:///etc/passwd\">", 38, 38);
        assert_eq!(gate_ooxml_zip(&xxe_zip).reason_code, "REJECT_OOXML_XXE");

        // 5. PDF /OpenAction and /JavaScript
        assert_eq!(gate_pdf(b"%PDF-1.7\n/OpenAction <<>>").reason_code, "REJECT_PDF_ACTIVE_CONTENT");
        assert_eq!(gate_pdf(b"%PDF-1.7\n/JavaScript (x)").reason_code, "REJECT_PDF_ACTIVE_CONTENT");

        // 6. DXF BLOCK/INSERT cycle
        let dxf_cyc = b"0\nSECTION\n2\nBLOCKS\n0\nBLOCK\n2\nA\n0\nINSERT\n2\nB\n0\nENDBLK\n0\nBLOCK\n2\nB\n0\nINSERT\n2\nA\n0\nENDBLK\n0\nENDSEC\n";
        assert_eq!(gate_dxf(dxf_cyc).reason_code, "REJECT_CAD_BLOCK_CYCLE");

        // 7. DXF NaN/Inf coord
        let dxf_nan = b"0\nLINE\n10\nNaN\n20\n1.0\n";
        assert_eq!(gate_dxf(dxf_nan).reason_code, "REJECT_CAD_NONFINITE_COORD");

        // 8. Shapefile bad magic
        assert_eq!(gate_shapefile(b"bad", b"", b"", b"", "https://x").reason_code, "REJECT_SHP_BAD_MAGIC");

        // 9. Polyglot kill preserved
        let poly = b"%PDF-1.7\n<html><body>ok</body></html>";
        assert_eq!(classify_exclusive_no_polyglot(poly, None).reason_code, "REJECT_POLYGLOT_AMBIGUOUS");
    }
}
