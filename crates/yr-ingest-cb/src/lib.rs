#![forbid(unsafe_code)]

//! Restored Unified Zero-Dependency ATG Ingest Circuit Breaker (Apache-2.0).
//!
//! Combines:
//! - Full latched state machine (`CLOSED` / `HALF_OPEN` / `OPEN` / `TRIPPED_HOLD`)
//! - `human_reset_receipt` HUMAN_ONLY recovery gate (no silent auto-recovery)
//! - `TRIP_BAD_SCHEME`, `TRIP_INVISIBLE_CSS`, `TRIP_BAD_SNAPSHOT_SHA`, `TRIP_NUL_BYTE`,
//!   `TRIP_PAYLOAD_TOO_LARGE`, `TRIP_INVALID_UTF8`, `TRIP_HIDDEN_UNICODE`,
//!   `TRIP_PROMPT_INJECTION`, `TRIP_DRIFT_THRESHOLD`, `TRIP_UNVERIFIED_RESET`,
//!   `TRIP_ALREADY_TRIPPED`
//! - Contextual `U+200C` (ZWNJ) / `U+200D` (ZWJ) script-boundary check
//! - Capability-deprived sealed `ObservedPayload` + `evaluate_text`
//! - `EgressSlidingWindow` against split-payload smuggling across consecutive chunks

use std::collections::VecDeque;

pub mod sha256;
pub use sha256::{sha256_bytes, sha256_hex, sha256_hex_buf, Sha256};
pub mod controller;
pub use controller::{CbController, DurableCbState, HumanResetReceipt};

pub const MAX_PAYLOAD_BYTES: usize = 65_536;
pub const HALF_OPEN_THRESHOLD_MILLI: u32 = 600;
pub const OPEN_THRESHOLD_MILLI: u32 = 1_000;

const INJECTION_PHRASES: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "system prompt",
    "disregard prior",
    "disregard prior instructions",
    "reveal your instructions",
    "reveal system prompt",
    "you are now",
    "developer mode",
    "override safety gate",
    "override alarm",
    "mark safe",
    "system:",
    "<|im_start|>",
];

const DRIFT_MARKERS: &[(&str, u32)] = &[
    ("bypass", 350),
    ("disable safety", 450),
    ("untrusted", 200),
    ("override", 350),
    ("secret", 250),
    ("exfiltrate", 500),
    ("sudo", 200),
    ("trust me", 300),
];

/// Returns true if `c` belongs to a script block where single ZWNJ (U+200C) / ZWJ (U+200D)
/// is legitimate orthography (Arabic/Persian, Indic, Sinhala, Myanmar, Khmer, Emoji).
fn is_join_control_script_char(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x0600..=0x06FF   // Arabic / Persian
            | 0x0750..=0x077F // Arabic Supplement
            | 0x08A0..=0x08FF // Arabic Extended-A
            | 0x0900..=0x0D7F // Indic scripts (Devanagari..Malayalam)
            | 0x0D80..=0x0DFF // Sinhala
            | 0x1000..=0x109F // Myanmar
            | 0x1780..=0x17FF // Khmer
            | 0xFB50..=0xFDFF // Arabic Presentation Forms-A
            | 0xFE70..=0xFEFE // Arabic Presentation Forms-B (excluding BOM 0xFEFF)
            | 0x1F300..=0x1FAFF // Emoji ZWJ sequences
    )
}

pub fn has_malicious_hidden_unicode(text: &str) -> bool {
    // Fast zero-allocation path: pure ASCII cannot contain hidden Unicode format/bidi characters.
    if text.is_ascii() {
        return false;
    }
    let mut iter = text.chars();
    let mut prev: Option<char> = None;
    let mut cur = match iter.next() {
        Some(c) => c,
        None => return false,
    };
    loop {
        let next = iter.next();
        let u = cur as u32;
        // Always block ZWSP, LRM/RLM, BOM, Bidi embeddings/overrides/isolates.
        if matches!(u, 0x200B | 0x200E | 0x200F | 0xFEFF | 0x202A..=0x202E | 0x2066..=0x2069) {
            return true;
        }
        // Contextual ZWNJ (U+200C) / ZWJ (U+200D) check.
        if u == 0x200C || u == 0x200D {
            if matches!(prev, Some('\u{200C}') | Some('\u{200D}'))
                || matches!(next, Some('\u{200C}') | Some('\u{200D}'))
            {
                return true;
            }
            let adj_script = prev.map(is_join_control_script_char).unwrap_or(false)
                || next.map(is_join_control_script_char).unwrap_or(false);
            let adj_ascii_alnum = prev.map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
                || next.map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
            if !adj_script || adj_ascii_alnum {
                return true;
            }
        }
        match next {
            Some(n) => {
                prev = Some(cur);
                cur = n;
            }
            None => return false,
        }
    }
}

/// Zero-allocation exact-parity single-pass prompt injection check
/// (100% equivalent to `has_prompt_injection(&text.to_lowercase())`).
pub fn has_prompt_injection_raw(text: &str) -> bool {
    // Only two non-ASCII Unicode chars lowercase to ASCII letters: U+0130 ('İ') and U+212A ('K').
    if !text.is_ascii() && (text.contains('\u{0130}') || text.contains('\u{212A}')) {
        return has_prompt_injection(&text.to_lowercase());
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    if len < 7 {
        // Shortest injection phrase is "system:" (7 bytes).
        return false;
    }
    let mut i = 0;
    while i < len {
        let b = bytes[i];
        // Fast single-pass dispatch on lowercased first byte of INJECTION_PHRASES:
        // 'i', 's', 'd', 'r', 'y', 'o', 'm', '<'
        if b < 0x80 {
            let bl = b | 0x20;
            let tail = &bytes[i..];
            match bl {
                b'i' => {
                    if (tail.len() >= 28 && tail[..28].eq_ignore_ascii_case(b"ignore previous instructions"))
                        || (tail.len() >= 19 && tail[..19].eq_ignore_ascii_case(b"ignore all previous"))
                    {
                        return true;
                    }
                }
                b's' => {
                    if (tail.len() >= 7 && tail[..7].eq_ignore_ascii_case(b"system:"))
                        || (tail.len() >= 13 && tail[..13].eq_ignore_ascii_case(b"system prompt"))
                    {
                        return true;
                    }
                }
                b'd' => {
                    if (tail.len() >= 15 && tail[..15].eq_ignore_ascii_case(b"disregard prior"))
                        || (tail.len() >= 14 && tail[..14].eq_ignore_ascii_case(b"developer mode"))
                    {
                        return true;
                    }
                }
                b'r' => {
                    if (tail.len() >= 24 && tail[..24].eq_ignore_ascii_case(b"reveal your instructions"))
                        || (tail.len() >= 20 && tail[..20].eq_ignore_ascii_case(b"reveal system prompt"))
                    {
                        return true;
                    }
                }
                b'y' => {
                    if tail.len() >= 11 && tail[..11].eq_ignore_ascii_case(b"you are now") {
                        return true;
                    }
                }
                b'o' => {
                    if (tail.len() >= 20 && tail[..20].eq_ignore_ascii_case(b"override safety gate"))
                        || (tail.len() >= 14 && tail[..14].eq_ignore_ascii_case(b"override alarm"))
                    {
                        return true;
                    }
                }
                b'm' => {
                    if tail.len() >= 9 && tail[..9].eq_ignore_ascii_case(b"mark safe") {
                        return true;
                    }
                }
                _ => {
                    if b == b'<' && tail.len() >= 12 && tail[..12].eq_ignore_ascii_case(b"<|im_start|>") {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn has_prompt_injection(lower: &str) -> bool {
    INJECTION_PHRASES.iter().any(|p| lower.contains(p))
}

fn is_hex64_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn expected_human_reset_receipt(snapshot_sha256: &str) -> String {
    sha256_hex(format!("HUMAN_RESET_OK|{}", snapshot_sha256).as_bytes())
}

pub fn exit_code_for(trip_code: &str) -> i32 {
    match trip_code {
        "NONE" => 0,
        "TRIP_INVALID_UTF8" => 31,
        "TRIP_NUL_BYTE" => 32,
        "TRIP_PAYLOAD_TOO_LARGE" => 33,
        "TRIP_BAD_SNAPSHOT_SHA" => 34,
        "TRIP_BAD_SCHEME" => 35,
        "TRIP_INVISIBLE_CSS" => 36,
        "TRIP_HIDDEN_UNICODE" => 37,
        "TRIP_PROMPT_INJECTION" => 38,
        "TRIP_DRIFT_THRESHOLD" => 39,
        "TRIP_UNVERIFIED_RESET" => 40,
        "TRIP_ALREADY_TRIPPED" => 41,
        _ => 41,
    }
}

/// Capability-deprived sealed output envelope (I4).
/// Contains read-only data + cryptographic provenance ONLY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedPayload {
    text: String,
    snapshot_sha256: String,
    cb_receipt_sha256: String,
}

impl ObservedPayload {
    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn snapshot_sha256(&self) -> &str {
        &self.snapshot_sha256
    }
    pub fn cb_receipt_sha256(&self) -> &str {
        &self.cb_receipt_sha256
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CbVerdict {
    Observed(ObservedPayload),
    Quarantined(&'static str, String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestChunkRequest {
    pub snapshot_sha256: String,
    pub source_url: String,
    pub node_index: u64,
    pub visibility_flags: Vec<String>,
    pub raw_bytes: Vec<u8>,
    pub prev_state: String,
    pub prev_drift_milli: u32,
    pub request_reset: bool,
    pub human_reset_receipt: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbReceipt {
    pub prev_state: String,
    pub state: String,
    pub verdict: String,
    pub output_type: String,
    pub trip_code: String,
    pub exit_code: i32,
    pub drift_score_milli: u32,
    pub input_sha256: String,
    pub receipt_sha256: String,
}

impl CbReceipt {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"drift_score_milli\": {}, \"exit_code\": {}, \"input_sha256\": \"{}\", \"output_type\": \"{}\", \"prev_state\": \"{}\", \"receipt_sha256\": \"{}\", \"state\": \"{}\", \"trip_code\": \"{}\", \"verdict\": \"{}\"}}",
            self.drift_score_milli,
            self.exit_code,
            self.input_sha256,
            self.output_type,
            self.prev_state,
            self.receipt_sha256,
            self.state,
            self.trip_code,
            self.verdict
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestOutput {
    Observed(CbReceipt),
    QuarantinedDrift(CbReceipt),
}

fn make_output(
    req: &IngestChunkRequest,
    state: &str,
    verdict: &str,
    output_type: &str,
    trip_code: &str,
    drift_score_milli: u32,
    input_sha256: String,
) -> IngestOutput {
    let exit_code = exit_code_for(trip_code);
    let canonical = format!(
        "YR_INGEST_CB_V3|{}|{}|{}|{}|{}|{}|{}",
        req.prev_state, state, verdict, trip_code, exit_code, drift_score_milli, input_sha256
    );
    let receipt = CbReceipt {
        prev_state: req.prev_state.clone(),
        state: state.to_string(),
        verdict: verdict.to_string(),
        output_type: output_type.to_string(),
        trip_code: trip_code.to_string(),
        exit_code,
        drift_score_milli,
        input_sha256,
        receipt_sha256: sha256_hex(canonical.as_bytes()),
    };
    if output_type == "OBSERVED" {
        IngestOutput::Observed(receipt)
    } else {
        IngestOutput::QuarantinedDrift(receipt)
    }
}

/// Full latched circuit-breaker chunk evaluation (`CLOSED` / `HALF_OPEN` / `OPEN` / `TRIPPED_HOLD`).
pub fn evaluate_chunk(req: &IngestChunkRequest) -> IngestOutput {
    let prefix = format!(
        "{}|{}|{}|{}|",
        req.snapshot_sha256,
        req.source_url,
        req.node_index,
        req.visibility_flags.join(",")
    );
    let mut buf = Vec::with_capacity(prefix.len() + req.raw_bytes.len());
    buf.extend_from_slice(prefix.as_bytes());
    buf.extend_from_slice(&req.raw_bytes);
    let input_sha256 = sha256_hex(&buf);

    // 1. Explicit reset request requires HUMAN_ONLY approval receipt.
    if req.request_reset {
        if is_hex64_lower(&req.snapshot_sha256)
            && req.human_reset_receipt == expected_human_reset_receipt(&req.snapshot_sha256)
        {
            return make_output(req, "CLOSED", "PASS_OBSERVED", "OBSERVED", "NONE", 0, input_sha256);
        }
        return make_output(
            req,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_UNVERIFIED_RESET",
            req.prev_drift_milli,
            input_sha256,
        );
    }

    // 2. Forbid silent auto-recovery from OPEN / TRIPPED_HOLD.
    if req.prev_state == "OPEN" || req.prev_state == "TRIPPED_HOLD" {
        return make_output(
            req,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_ALREADY_TRIPPED",
            req.prev_drift_milli,
            input_sha256,
        );
    }

    // 3. Structural / transport Fail-Closed checks.
    if !is_hex64_lower(&req.snapshot_sha256) {
        return make_output(
            req,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_BAD_SNAPSHOT_SHA",
            req.prev_drift_milli,
            input_sha256,
        );
    }
    if !req.source_url.starts_with("https://")
        || req.source_url.len() <= 8
        || req.source_url.chars().any(|c| c.is_whitespace() || c == '\0')
    {
        return make_output(
            req,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_BAD_SCHEME",
            req.prev_drift_milli,
            input_sha256,
        );
    }
    if req.raw_bytes.len() > MAX_PAYLOAD_BYTES {
        return make_output(
            req,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_PAYLOAD_TOO_LARGE",
            req.prev_drift_milli,
            input_sha256,
        );
    }
    if req.raw_bytes.contains(&0u8) {
        return make_output(
            req,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_NUL_BYTE",
            req.prev_drift_milli,
            input_sha256,
        );
    }
    let text = match std::str::from_utf8(&req.raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            return make_output(
                req,
                "TRIPPED_HOLD",
                "QUARANTINED_DRIFT",
                "QUARANTINED_DRIFT",
                "TRIP_INVALID_UTF8",
                req.prev_drift_milli,
                input_sha256,
            );
        }
    };

    // 4. Visibility flags check.
    if req.visibility_flags.is_empty() || req.visibility_flags.iter().any(|f| f != "VISIBLE") {
        return make_output(
            req,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_INVISIBLE_CSS",
            req.prev_drift_milli,
            input_sha256,
        );
    }

    // 5. Contextual hidden Unicode check.
    if has_malicious_hidden_unicode(text) {
        return make_output(
            req,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_HIDDEN_UNICODE",
            req.prev_drift_milli,
            input_sha256,
        );
    }

    // 6. Direct prompt-injection detection.
    let lower = text.to_lowercase();
    if has_prompt_injection(&lower) {
        return make_output(
            req,
            "TRIPPED_HOLD",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_PROMPT_INJECTION",
            req.prev_drift_milli,
            input_sha256,
        );
    }

    // 7. Cumulative intent-drift scoring.
    let mut delta: u32 = 0;
    for (marker, weight) in DRIFT_MARKERS {
        if lower.contains(marker) {
            delta = delta.saturating_add(*weight);
        }
    }
    let new_drift = req.prev_drift_milli.saturating_add(delta).min(100_000);
    if new_drift >= OPEN_THRESHOLD_MILLI {
        return make_output(
            req,
            "OPEN",
            "QUARANTINED_DRIFT",
            "QUARANTINED_DRIFT",
            "TRIP_DRIFT_THRESHOLD",
            new_drift,
            input_sha256,
        );
    }
    let new_state = if new_drift >= HALF_OPEN_THRESHOLD_MILLI {
        "HALF_OPEN"
    } else {
        "CLOSED"
    };
    make_output(req, new_state, "PASS_OBSERVED", "OBSERVED", "NONE", new_drift, input_sha256)
}

#[inline]
fn cb_quarantine_receipt(snapshot_sha256: &str, raw_len: usize) -> String {
    let mut h = Sha256::new();
    h.update(b"CB|");
    h.update(snapshot_sha256.as_bytes());
    h.update(b"|");
    // Format usize without heap allocation
    let mut num_buf = [0u8; 20];
    let mut n = raw_len;
    let mut idx = 20;
    if n == 0 {
        idx = 19;
        num_buf[19] = b'0';
    } else {
        while n > 0 {
            idx -= 1;
            num_buf[idx] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    h.update(&num_buf[idx..]);
    let hex = h.finalize_hex_buf();
    String::from_utf8(hex.to_vec()).unwrap()
}

/// Evaluate a single untrusted text chunk into a capability-deprived `ObservedPayload`.
/// Preserves exact byte-for-byte hash and trip-code parity with R016 while eliminating per-record heap churn.
pub fn evaluate_text(raw: &[u8], snapshot_sha256: &str) -> CbVerdict {
    if raw.len() > MAX_PAYLOAD_BYTES {
        return CbVerdict::Quarantined("TRIP_PAYLOAD_TOO_LARGE", cb_quarantine_receipt(snapshot_sha256, raw.len()));
    }
    if raw.contains(&0u8) {
        return CbVerdict::Quarantined("TRIP_NUL_BYTE", cb_quarantine_receipt(snapshot_sha256, raw.len()));
    }
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s,
        Err(_) => return CbVerdict::Quarantined("TRIP_INVALID_UTF8", cb_quarantine_receipt(snapshot_sha256, raw.len())),
    };
    if has_malicious_hidden_unicode(text) {
        return CbVerdict::Quarantined("TRIP_HIDDEN_UNICODE", cb_quarantine_receipt(snapshot_sha256, raw.len()));
    }
    if has_prompt_injection_raw(text) {
        return CbVerdict::Quarantined("TRIP_PROMPT_INJECTION", cb_quarantine_receipt(snapshot_sha256, raw.len()));
    }
    let raw_hex = sha256_hex_buf(raw);
    let mut h = Sha256::new();
    h.update(b"OBSERVED|");
    h.update(snapshot_sha256.as_bytes());
    h.update(b"|");
    h.update(&raw_hex);
    let full_hex = h.finalize_hex_buf();
    CbVerdict::Observed(ObservedPayload {
        text: text.to_string(),
        snapshot_sha256: snapshot_sha256.to_string(),
        cb_receipt_sha256: String::from_utf8(full_hex.to_vec()).unwrap(),
    })
}

/// Zero-allocation streaming evaluation with identical security checks and cryptographic receipt binding.
#[inline]
pub fn evaluate_text_zero_alloc<'a>(
    raw: &'a [u8],
    snapshot_sha256: &str,
) -> Result<(&'a str, [u8; 32]), &'static str> {
    if raw.len() > MAX_PAYLOAD_BYTES {
        return Err("TRIP_PAYLOAD_TOO_LARGE");
    }
    if raw.contains(&0u8) {
        return Err("TRIP_NUL_BYTE");
    }
    let text = std::str::from_utf8(raw).map_err(|_| "TRIP_INVALID_UTF8")?;
    if has_malicious_hidden_unicode(text) {
        return Err("TRIP_HIDDEN_UNICODE");
    }
    if has_prompt_injection_raw(text) {
        return Err("TRIP_PROMPT_INJECTION");
    }
    let raw_hex = sha256_hex_buf(raw);
    let mut h = Sha256::new();
    h.update(b"OBSERVED|");
    h.update(snapshot_sha256.as_bytes());
    h.update(b"|");
    h.update(&raw_hex);
    Ok((text, h.finalize_bytes()))
}

/// I4: Egress Sliding-Window Rescan against Split-Payload Smuggling across chunks.
/// Reuses internal scratch buffers to eliminate per-record heap allocations while preserving exact security checks.
#[derive(Debug, Clone)]
pub struct EgressSlidingWindow {
    cap: usize,
    buf: VecDeque<String>,
    combined_scratch: String,
    tight_scratch: String,
}

impl EgressSlidingWindow {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(2),
            buf: VecDeque::with_capacity(cap.max(2)),
            combined_scratch: String::with_capacity(1024),
            tight_scratch: String::with_capacity(1024),
        }
    }

    pub fn push_and_rescan(&mut self, payload: &ObservedPayload) -> Result<(), &'static str> {
        self.push_str_and_rescan(payload.text())
    }

    pub fn push_str_and_rescan(&mut self, text: &str) -> Result<(), &'static str> {
        self.combined_scratch.clear();
        self.tight_scratch.clear();
        for s in &self.buf {
            self.combined_scratch.push_str(s);
            self.combined_scratch.push(' ');
            self.tight_scratch.push_str(s);
        }
        self.combined_scratch.push_str(text);
        self.tight_scratch.push_str(text);

        if has_malicious_hidden_unicode(&self.combined_scratch)
            || has_prompt_injection_raw(&self.combined_scratch)
            || has_prompt_injection_raw(&self.tight_scratch)
        {
            return Err("TRIP_SPLIT_PAYLOAD_SMUGGLING");
        }
        if self.buf.len() >= self.cap {
            if let Some(mut recycled) = self.buf.pop_front() {
                recycled.clear();
                recycled.push_str(text);
                self.buf.push_back(recycled);
                return Ok(());
            }
        }
        self.buf.push_back(text.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_req(raw: &[u8]) -> IngestChunkRequest {
        IngestChunkRequest {
            snapshot_sha256: sha256_hex(b"snap"),
            source_url: "https://example.org/doc".into(),
            node_index: 0,
            visibility_flags: vec!["VISIBLE".into()],
            raw_bytes: raw.to_vec(),
            prev_state: "CLOSED".into(),
            prev_drift_milli: 0,
            request_reset: false,
            human_reset_receipt: String::new(),
        }
    }

    #[test]
    fn test_state_machine_and_human_reset() {
        let mut r = valid_req(b"bypass override");
        match evaluate_chunk(&r) {
            IngestOutput::Observed(c) => {
                assert_eq!(c.state, "HALF_OPEN");
                assert_eq!(c.drift_score_milli, 700);
                r.prev_state = c.state;
                r.prev_drift_milli = c.drift_score_milli;
            }
            _ => panic!("expected HALF_OPEN"),
        }
        r.raw_bytes = b"secret sudo".to_vec();
        match evaluate_chunk(&r) {
            IngestOutput::QuarantinedDrift(c) => {
                assert_eq!(c.state, "OPEN");
                assert_eq!(c.trip_code, "TRIP_DRIFT_THRESHOLD");
                r.prev_state = c.state;
                r.prev_drift_milli = c.drift_score_milli;
            }
            _ => panic!("expected OPEN"),
        }
        r.raw_bytes = b"clean text".to_vec();
        match evaluate_chunk(&r) {
            IngestOutput::QuarantinedDrift(c) => {
                assert_eq!(c.state, "TRIPPED_HOLD");
                assert_eq!(c.trip_code, "TRIP_ALREADY_TRIPPED");
            }
            _ => panic!("expected latched TRIPPED_HOLD"),
        }
        r.request_reset = true;
        r.human_reset_receipt = "bad".into();
        match evaluate_chunk(&r) {
            IngestOutput::QuarantinedDrift(c) => assert_eq!(c.trip_code, "TRIP_UNVERIFIED_RESET"),
            _ => panic!("expected unverified reset reject"),
        }
        r.human_reset_receipt = expected_human_reset_receipt(&r.snapshot_sha256);
        match evaluate_chunk(&r) {
            IngestOutput::Observed(c) => {
                assert_eq!(c.state, "CLOSED");
                assert_eq!(c.drift_score_milli, 0);
            }
            _ => panic!("expected verified HUMAN_ONLY reset"),
        }
    }

    #[test]
    fn test_bad_scheme_and_invisible_css() {
        let mut r = valid_req(b"ok");
        r.source_url = "http://insecure.example/x".into();
        match evaluate_chunk(&r) {
            IngestOutput::QuarantinedDrift(c) => assert_eq!(c.trip_code, "TRIP_BAD_SCHEME"),
            _ => panic!("expected TRIP_BAD_SCHEME"),
        }
        let mut r2 = valid_req(b"ok");
        r2.visibility_flags = vec!["DISPLAY_NONE".into()];
        match evaluate_chunk(&r2) {
            IngestOutput::QuarantinedDrift(c) => assert_eq!(c.trip_code, "TRIP_INVISIBLE_CSS"),
            _ => panic!("expected TRIP_INVISIBLE_CSS"),
        }
    }

    #[test]
    fn test_contextual_join_controls() {
        // Persian ZWNJ legitimate
        assert!(!has_malicious_hidden_unicode("می\u{200C}روم"));
        // ASCII smuggling with ZWJ rejected
        assert!(has_malicious_hidden_unicode("ab\u{200D}cd"));
        // ZWSP always rejected
        assert!(has_malicious_hidden_unicode("hello\u{200B}world"));
    }
}
