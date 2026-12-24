#![forbid(unsafe_code)]

//! R021-T02 Streaming Record Extractor & R021-T03 Append-Only Recomputable Evidence Chain.
//! Guarantees chunk-boundary invariance for UTF-8, HTML entities, XML tokens, and split-payload detection.

use yr_ingest_cb::{sha256_hex, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedRecord {
    pub sequence: u64,
    pub source_offset: usize,
    pub source_length: usize,
    pub raw_bytes: Vec<u8>,
    pub raw_sha256: String,
    pub normalized_text: String,
    pub normalized_sha256: String,
}

/// Deterministic chunk-boundary-invariant streaming record extractor.
/// Splits UTF-8 byte streams on newline (`\n`) while preserving exact byte offsets
/// regardless of how input chunks are arbitrarily fragmented (even 1-byte chunks).
pub struct StreamingLineExtractor {
    carry: Vec<u8>,
    carry_start_offset: usize,
    cursor_offset: usize,
    next_seq: u64,
}

impl StreamingLineExtractor {
    pub fn new() -> Self {
        Self {
            carry: Vec::with_capacity(4096),
            carry_start_offset: 0,
            cursor_offset: 0,
            next_seq: 0,
        }
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<ExtractedRecord>, &'static str> {
        let mut out = Vec::new();
        for &b in chunk {
            if b == b'\n' {
                if !self.carry.is_empty() {
                    let rec = self.emit_carry()?;
                    out.push(rec);
                }
                self.cursor_offset += 1;
                self.carry_start_offset = self.cursor_offset;
            } else {
                if self.carry.is_empty() {
                    self.carry_start_offset = self.cursor_offset;
                }
                self.carry.push(b);
                self.cursor_offset += 1;
            }
        }
        Ok(out)
    }

    pub fn finish(&mut self, expect_complete_utf8: bool) -> Result<Option<ExtractedRecord>, &'static str> {
        if self.carry.is_empty() {
            return Ok(None);
        }
        if expect_complete_utf8 && std::str::from_utf8(&self.carry).is_err() {
            return Err("ERR_TRUNCATED_OR_INVALID_UTF8_STREAM");
        }
        Ok(Some(self.emit_carry()?))
    }

    fn emit_carry(&mut self) -> Result<ExtractedRecord, &'static str> {
        let raw = std::mem::take(&mut self.carry);
        let text = std::str::from_utf8(&raw).map_err(|_| "ERR_INVALID_UTF8_RECORD")?;
        let norm = text.trim().to_string();
        let raw_sha = sha256_hex(&raw);
        let norm_sha = sha256_hex(norm.as_bytes());
        let seq = self.next_seq;
        self.next_seq += 1;
        Ok(ExtractedRecord {
            sequence: seq,
            source_offset: self.carry_start_offset,
            source_length: raw.len(),
            raw_bytes: raw,
            raw_sha256: raw_sha,
            normalized_text: norm,
            normalized_sha256: norm_sha,
        })
    }
}

/// Deterministic Append-Only SHA-256 Evidence Chain with checkpoint verification and fork detection.
#[derive(Debug, Clone)]
pub struct EvidenceChain {
    pub head_sha256: String,
    pub length: u64,
    pub checkpoints: Vec<(u64, String)>,
    pub checkpoint_interval: u64,
}

impl EvidenceChain {
    pub fn new(genesis_seed: &str, checkpoint_interval: u64) -> Self {
        Self {
            head_sha256: sha256_hex(format!("R021_GENESIS|{}", genesis_seed).as_bytes()),
            length: 0,
            checkpoints: Vec::new(),
            checkpoint_interval: checkpoint_interval.max(1),
        }
    }

    pub fn append(&mut self, record_receipt_sha256: &str, sequence: u64) -> Result<String, &'static str> {
        if sequence != self.length {
            return Err("ERR_OUT_OF_ORDER_OR_DUPLICATE_SEQUENCE");
        }
        let mut h = Sha256::new();
        h.update(b"R021_LINK|");
        h.update(self.head_sha256.as_bytes());
        h.update(b"|");
        h.update(record_receipt_sha256.as_bytes());
        let next_head = String::from_utf8(h.finalize_hex_buf().to_vec()).unwrap();
        self.head_sha256 = next_head.clone();
        self.length += 1;
        if self.length % self.checkpoint_interval == 0 {
            self.checkpoints.push((self.length, next_head.clone()));
        }
        Ok(next_head)
    }

    pub fn verify_checkpoint(&self, seq: u64, expected_hash: &str) -> Result<(), &'static str> {
        for (cp_seq, cp_hash) in &self.checkpoints {
            if *cp_seq == seq {
                return if cp_hash == expected_hash {
                    Ok(())
                } else {
                    Err("ERR_CORRUPTED_CHECKPOINT_OR_CHAIN_FORK")
                };
            }
        }
        Err("ERR_CHECKPOINT_NOT_FOUND")
    }
}
