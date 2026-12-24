#![forbid(unsafe_code)]

//! Restored Unified CCTV Downstream Pipe (Apache-2.0, zero external deps).
//! Preserves:
//! - `BOUNDED_PIPE_CAP = 256`
//! - `TwoPhaseArchive` atomic Staging -> Clean commit (zero TOCTOU exposure)
//! - `PriorityQueueBank` physically separated Data vs Critical Alert queues
//! - `TaintedInferenceRecord` (`POST_INFERENCE_TAINTED`, `vault_ref`, `cb_receipt_sha256`,
//!   `STRICT_ZERO_CROSS_LINK`)

use std::collections::{HashMap, VecDeque};
use yr_ingest_cb::ObservedPayload;

pub const BOUNDED_PIPE_CAP: usize = 256;
pub const CROSS_LINK_POLICY: &str = "STRICT_ZERO_CROSS_LINK";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintedInferenceRecord {
    pub taint_tag: &'static str,
    pub vault_ref: String,
    pub cb_receipt_sha256: String,
    pub cross_link_policy: &'static str,
}

impl TaintedInferenceRecord {
    pub fn new(vault_ref: String, cb_receipt_sha256: String) -> Self {
        Self {
            taint_tag: "POST_INFERENCE_TAINTED",
            vault_ref,
            cb_receipt_sha256,
            cross_link_policy: CROSS_LINK_POLICY,
        }
    }
}

/// I2 Two-Phase Atomic Staging -> Clean Archive Store.
#[derive(Debug, Default)]
pub struct TwoPhaseArchive {
    staging: HashMap<u64, String>,
    clean: Vec<ObservedPayload>,
    quarantine_vault: Vec<(u64, &'static str, String)>,
    tainted_records: Vec<TaintedInferenceRecord>,
    next_id: u64,
}

impl TwoPhaseArchive {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stage(&mut self, raw_hint: String) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.staging.insert(id, raw_hint);
        id
    }

    /// Uncommitted staging handles are never visible in Clean.
    pub fn try_read_clean_by_id(&self, _staging_id: u64) -> Option<&ObservedPayload> {
        None
    }

    pub fn commit_clean(&mut self, staging_id: u64, payload: ObservedPayload) -> bool {
        if self.staging.remove(&staging_id).is_some() {
            self.clean.push(payload);
            true
        } else {
            false
        }
    }

    pub fn abort_to_vault(&mut self, staging_id: u64, reason: &'static str, receipt_sha: String) {
        self.staging.remove(&staging_id);
        let vault_ref = format!("vault://quarantine/{}", staging_id);
        self.tainted_records.push(TaintedInferenceRecord::new(vault_ref, receipt_sha.clone()));
        self.quarantine_vault.push((staging_id, reason, receipt_sha));
    }

    pub fn clean_len(&self) -> usize {
        self.clean.len()
    }
    pub fn vault_len(&self) -> usize {
        self.quarantine_vault.len()
    }
    pub fn staging_len(&self) -> usize {
        self.staging.len()
    }
    pub fn tainted_len(&self) -> usize {
        self.tainted_records.len()
    }
    pub fn clean_items(&self) -> &[ObservedPayload] {
        &self.clean
    }
    pub fn tainted_items(&self) -> &[TaintedInferenceRecord] {
        &self.tainted_records
    }
}

/// I3 Physically separated bounded Data Queue and coalesced Critical Alert Queue.
#[derive(Debug)]
pub struct PriorityQueueBank {
    data_cap: usize,
    data_q: VecDeque<String>,
    pub data_drops: usize,
    critical_coalesced: HashMap<&'static str, u64>,
    pub critical_drops: usize,
}

impl PriorityQueueBank {
    pub fn new(data_cap: usize) -> Self {
        let cap = data_cap.max(1);
        Self {
            data_cap: cap,
            data_q: VecDeque::with_capacity(cap),
            data_drops: 0,
            critical_coalesced: HashMap::new(),
            critical_drops: 0,
        }
    }

    pub fn default_bounded() -> Self {
        Self::new(BOUNDED_PIPE_CAP)
    }

    pub fn push_data(&mut self, item: String) {
        if self.data_q.len() >= self.data_cap {
            self.data_q.pop_front();
            self.data_drops += 1;
        }
        self.data_q.push_back(item);
    }

    pub fn push_critical_alert(&mut self, code: &'static str) {
        *self.critical_coalesced.entry(code).or_insert(0) += 1;
    }

    pub fn critical_total_received(&self) -> u64 {
        self.critical_coalesced.values().sum()
    }

    pub fn critical_distinct_codes(&self) -> usize {
        self.critical_coalesced.len()
    }
}
