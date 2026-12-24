#![forbid(unsafe_code)]

//! R021-T04 Safe Disposal Controller & Bounded Adaptive Storage Manager.
//! Enforces all 12 lifecycle states, 5 forbidden transitions, 8 disposal preconditions,
//! retention classifications, and high/critical/low storage watermarks.

use std::fs;
use std::path::{Path, PathBuf};
use yr_ingest_cb::sha256_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataLifecycleState {
    Discovered,
    Acquired,
    VerifiedSource,
    Staged,
    Processing,
    Processed,
    EvidenceCommitted,
    RecomputabilityVerified,
    DisposalEligible,
    Disposed,
    Retained,
    Hold,
}

impl DataLifecycleState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Discovered => "DISCOVERED",
            Self::Acquired => "ACQUIRED",
            Self::VerifiedSource => "VERIFIED_SOURCE",
            Self::Staged => "STAGED",
            Self::Processing => "PROCESSING",
            Self::Processed => "PROCESSED",
            Self::EvidenceCommitted => "EVIDENCE_COMMITTED",
            Self::RecomputabilityVerified => "RECOMPUTABILITY_VERIFIED",
            Self::DisposalEligible => "DISPOSAL_ELIGIBLE",
            Self::Disposed => "DISPOSED",
            Self::Retained => "RETAINED",
            Self::Hold => "HOLD",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReacquisitionClass {
    ImmutablePublicArchive,
    VersionedPublicDataset,
    MutablePublicResource,
    RestrictedLicenseData,
    UnreproducibleFailureInput,
}

impl ReacquisitionClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ImmutablePublicArchive => "IMMUTABLE_PUBLIC_ARCHIVE",
            Self::VersionedPublicDataset => "VERSIONED_PUBLIC_DATASET",
            Self::MutablePublicResource => "MUTABLE_PUBLIC_RESOURCE",
            Self::RestrictedLicenseData => "RESTRICTED_LICENSE_DATA",
            Self::UnreproducibleFailureInput => "UNREPRODUCIBLE_FAILURE_INPUT",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DisposalReceipt {
    pub source_id: String,
    pub staging_path: String,
    pub raw_sha256: String,
    pub evidence_chain_head: String,
    pub disposition: &'static str,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone)]
pub struct SourceLifecycle {
    pub source_id: String,
    pub state: DataLifecycleState,
    pub class: ReacquisitionClass,
    pub staging_path: Option<PathBuf>,
    pub raw_sha256: String,
    pub evidence_committed: bool,
    pub evidence_hash_verified: bool,
    pub recomputability_verified: bool,
    pub has_unresolved_counterexample: bool,
    pub has_pending_retry: bool,
    pub active_worker_refs: usize,
    pub minimal_reproducer_saved: bool,
    pub trace: Vec<String>,
}

impl SourceLifecycle {
    pub fn new(source_id: &str, class: ReacquisitionClass, raw_sha256: &str) -> Self {
        Self {
            source_id: source_id.to_string(),
            state: DataLifecycleState::Discovered,
            class,
            staging_path: None,
            raw_sha256: raw_sha256.to_string(),
            evidence_committed: false,
            evidence_hash_verified: false,
            recomputability_verified: false,
            has_unresolved_counterexample: false,
            has_pending_retry: false,
            active_worker_refs: 0,
            minimal_reproducer_saved: false,
            trace: vec!["DISCOVERED".to_string()],
        }
    }

    pub fn transition(&mut self, next: DataLifecycleState) -> Result<(), &'static str> {
        // Enforce all 5 explicitly forbidden transitions (FAIL_CLOSED).
        match (self.state, next) {
            (DataLifecycleState::Processing, DataLifecycleState::Disposed) => {
                return Err("FORBIDDEN_PROCESSING_TO_DISPOSED");
            }
            (DataLifecycleState::Processed, DataLifecycleState::Disposed) if !self.evidence_committed => {
                return Err("FORBIDDEN_PROCESSED_TO_DISPOSED_WITHOUT_EVIDENCE");
            }
            (DataLifecycleState::Hold, DataLifecycleState::Disposed) => {
                return Err("FORBIDDEN_HOLD_TO_DISPOSED_WITHOUT_AUTHORITY");
            }
            (_, DataLifecycleState::Disposed) => {
                if self.raw_sha256.is_empty() {
                    return Err("FORBIDDEN_UNKNOWN_SOURCE_TO_DISPOSED");
                }
                if self.class == ReacquisitionClass::UnreproducibleFailureInput && !self.minimal_reproducer_saved {
                    return Err("FORBIDDEN_FAILURE_INPUT_TO_DISPOSED_WITHOUT_REPRODUCER");
                }
                if self.state != DataLifecycleState::DisposalEligible {
                    return Err("FORBIDDEN_DISPOSAL_NOT_ELIGIBLE");
                }
            }
            _ => {}
        }
        self.state = next;
        self.trace.push(next.as_str().to_string());
        Ok(())
    }

    /// Evaluate S06 Recomputability Gate + S07 Safe Disposal preconditions.
    pub fn evaluate_disposal_eligibility(&mut self) -> Result<DataLifecycleState, &'static str> {
        if self.state != DataLifecycleState::EvidenceCommitted
            || !self.evidence_committed
            || !self.evidence_hash_verified
        {
            return Err("DENY_EVIDENCE_NOT_COMMITTED_AND_VERIFIED");
        }
        if self.has_unresolved_counterexample
            || self.has_pending_retry
            || self.active_worker_refs > 0
        {
            self.transition(DataLifecycleState::Hold)?;
            return Ok(DataLifecycleState::Hold);
        }
        match self.class {
            ReacquisitionClass::ImmutablePublicArchive | ReacquisitionClass::VersionedPublicDataset => {
                if !self.recomputability_verified {
                    self.transition(DataLifecycleState::Retained)?;
                    return Ok(DataLifecycleState::Retained);
                }
                self.transition(DataLifecycleState::RecomputabilityVerified)?;
                self.transition(DataLifecycleState::DisposalEligible)?;
                Ok(DataLifecycleState::DisposalEligible)
            }
            ReacquisitionClass::MutablePublicResource
            | ReacquisitionClass::RestrictedLicenseData
            | ReacquisitionClass::UnreproducibleFailureInput => {
                // Must NEVER dispose non-reacquirable / mutable / failure inputs unconditionally.
                self.transition(DataLifecycleState::Retained)?;
                Ok(DataLifecycleState::Retained)
            }
        }
    }

    /// Execute physical deletion of eligible staging file ONLY after all 8 preconditions hold.
    pub fn execute_safe_disposal(
        &mut self,
        evidence_chain_head: &str,
    ) -> Result<DisposalReceipt, &'static str> {
        if self.state != DataLifecycleState::DisposalEligible {
            return Err("FORBIDDEN_DISPOSAL_NOT_ELIGIBLE");
        }
        if !self.evidence_committed
            || !self.evidence_hash_verified
            || !self.recomputability_verified
            || self.has_unresolved_counterexample
            || self.has_pending_retry
            || self.active_worker_refs > 0
        {
            return Err("DENY_DISPOSAL_PRECONDITION_FAILED");
        }
        let path = self.staging_path.clone().ok_or("ERR_NO_STAGING_PATH")?;
        if path.exists() {
            fs::remove_file(&path).map_err(|_| "ERR_DISPOSAL_REMOVE_FAILED")?;
        }
        self.transition(DataLifecycleState::Disposed)?;
        let canonical = format!(
            "R021_DISPOSAL|{}|{}|{}|DISPOSED",
            self.source_id, self.raw_sha256, evidence_chain_head
        );
        Ok(DisposalReceipt {
            source_id: self.source_id.clone(),
            staging_path: path.to_string_lossy().to_string(),
            raw_sha256: self.raw_sha256.clone(),
            evidence_chain_head: evidence_chain_head.to_string(),
            disposition: "DISPOSED",
            receipt_sha256: sha256_hex(canonical.as_bytes()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageAction {
    Normal,
    HighWatermarkBackpressure,
    CriticalWatermarkHold,
    LowWatermarkResumeEligible,
}

pub struct BoundedStorageController {
    pub high_pct: u8,
    pub critical_pct: u8,
    pub low_pct: u8,
    pub in_hold: bool,
}

impl BoundedStorageController {
    pub fn new() -> Self {
        Self {
            high_pct: 80,
            critical_pct: 90,
            low_pct: 60,
            in_hold: false,
        }
    }

    pub fn evaluate_usage(&mut self, used_pct: u8, authorized_resume: bool) -> StorageAction {
        if used_pct >= self.critical_pct {
            self.in_hold = true;
            return StorageAction::CriticalWatermarkHold;
        }
        if used_pct >= self.high_pct {
            return StorageAction::HighWatermarkBackpressure;
        }
        if self.in_hold {
            if used_pct <= self.low_pct && authorized_resume {
                self.in_hold = false;
                return StorageAction::LowWatermarkResumeEligible;
            }
            return StorageAction::CriticalWatermarkHold;
        }
        StorageAction::Normal
    }
}

/// Write a crash-consistent staging copy for a verified source (never touching read-only originals).
pub fn stage_copy(src: &Path, staging_dir: &Path, source_id: &str) -> Result<PathBuf, &'static str> {
    fs::create_dir_all(staging_dir).map_err(|_| "ERR_STAGING_DIR")?;
    let dst = staging_dir.join(format!("{}.staged", source_id));
    if dst.exists() {
        if let Ok(mut perms) = fs::metadata(&dst).map(|m| m.permissions()) {
            perms.set_readonly(false);
            let _ = fs::set_permissions(&dst, perms);
        }
        let _ = fs::remove_file(&dst);
    }
    fs::copy(src, &dst).map_err(|_| "ERR_STAGING_COPY")?;
    if let Ok(mut perms) = fs::metadata(&dst).map(|m| m.permissions()) {
        perms.set_readonly(false);
        let _ = fs::set_permissions(&dst, perms);
    }
    Ok(dst)
}
