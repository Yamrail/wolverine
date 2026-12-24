#![forbid(unsafe_code)]

//! Durable, thread-safe Circuit Breaker Controller (`R016-T03`).
//! Implements:
//! - Monotonic `Instant` timeout for `OPEN -> HALF_OPEN` (immune to wall-clock jumps)
//! - Durable file-backed `TRIPPED_HOLD` persistence across process restarts (atomic write+rename)
//! - Authenticated `HumanResetReceipt` (external operator secret, actor_id, scope, nonce replay
//!   protection, expiration window) — closes `CE-CB-006-RECEIPT-WEAK`.
//! - Append-only in-memory transition audit trail.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::sha256_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableCbState {
    Closed,
    Open,
    HalfOpen,
    TrippedHold,
}

impl DurableCbState {
    pub fn as_str(&self) -> &'static str {
        match self {
            DurableCbState::Closed => "CLOSED",
            DurableCbState::Open => "OPEN",
            DurableCbState::HalfOpen => "HALF_OPEN",
            DurableCbState::TrippedHold => "TRIPPED_HOLD",
        }
    }

    fn from_str_strict(s: &str) -> Option<Self> {
        match s.trim() {
            "CLOSED" => Some(DurableCbState::Closed),
            "OPEN" => Some(DurableCbState::Open),
            "HALF_OPEN" => Some(DurableCbState::HalfOpen),
            "TRIPPED_HOLD" => Some(DurableCbState::TrippedHold),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanResetReceipt {
    pub actor_id: String,
    pub scope: String,
    pub nonce: String,
    pub issued_epoch_s: u64,
    pub expires_epoch_s: u64,
    pub snapshot_sha256: String,
    pub mac_sha256: String,
}

impl HumanResetReceipt {
    pub fn sign_with_secret(
        operator_secret: &str,
        actor_id: &str,
        scope: &str,
        nonce: &str,
        issued_epoch_s: u64,
        expires_epoch_s: u64,
        snapshot_sha256: &str,
    ) -> Self {
        let canonical = format!(
            "HR_V2|{}|{}|{}|{}|{}|{}|{}",
            operator_secret, actor_id, scope, nonce, issued_epoch_s, expires_epoch_s, snapshot_sha256
        );
        Self {
            actor_id: actor_id.to_string(),
            scope: scope.to_string(),
            nonce: nonce.to_string(),
            issued_epoch_s,
            expires_epoch_s,
            snapshot_sha256: snapshot_sha256.to_string(),
            mac_sha256: sha256_hex(canonical.as_bytes()),
        }
    }

    fn verify_mac(&self, operator_secret: &str) -> bool {
        let expected = Self::sign_with_secret(
            operator_secret,
            &self.actor_id,
            &self.scope,
            &self.nonce,
            self.issued_epoch_s,
            self.expires_epoch_s,
            &self.snapshot_sha256,
        );
        // Constant-time-style byte fold comparison
        let a = self.mac_sha256.as_bytes();
        let b = expected.mac_sha256.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

struct InnerState {
    state: DurableCbState,
    open_since: Option<Instant>,
    used_nonces: HashSet<String>,
    audit_log: Vec<String>,
}

pub struct CbController {
    state_file: Option<PathBuf>,
    open_timeout: Duration,
    operator_secret: String,
    expected_scope: String,
    allowed_actors: HashSet<String>,
    inner: Mutex<InnerState>,
}

impl CbController {
    pub fn new(
        state_file: Option<&Path>,
        open_timeout: Duration,
        operator_secret: &str,
        expected_scope: &str,
        allowed_actors: &[&str],
    ) -> Self {
        let mut loaded_state = DurableCbState::Closed;
        let mut loaded_nonces = HashSet::new();
        if let Some(p) = state_file {
            if let Ok(txt) = fs::read_to_string(p) {
                let mut lines = txt.lines();
                if let Some(first) = lines.next() {
                    if let Some(st) = DurableCbState::from_str_strict(first) {
                        loaded_state = st;
                    } else {
                        // Fail-closed on corrupted persisted state file!
                        loaded_state = DurableCbState::TrippedHold;
                    }
                }
                for n in lines {
                    if !n.trim().is_empty() {
                        loaded_nonces.insert(n.trim().to_string());
                    }
                }
            }
        }
        Self {
            state_file: state_file.map(|p| p.to_path_buf()),
            open_timeout,
            operator_secret: operator_secret.to_string(),
            expected_scope: expected_scope.to_string(),
            allowed_actors: allowed_actors.iter().map(|s| s.to_string()).collect(),
            inner: Mutex::new(InnerState {
                state: loaded_state,
                open_since: if loaded_state == DurableCbState::Open {
                    Some(Instant::now())
                } else {
                    None
                },
                used_nonces: loaded_nonces,
                audit_log: vec![format!("INIT|{}", loaded_state.as_str())],
            }),
        }
    }

    fn persist_locked(&self, st: &InnerState) -> Result<(), &'static str> {
        let Some(p) = &self.state_file else {
            return Ok(());
        };
        let mut body = String::new();
        body.push_str(st.state.as_str());
        body.push('\n');
        let mut nonces: Vec<&String> = st.used_nonces.iter().collect();
        nonces.sort();
        for n in nonces {
            body.push_str(n);
            body.push('\n');
        }
        let tmp = p.with_extension("tmp");
        fs::write(&tmp, body.as_bytes()).map_err(|_| "ERR_PERSIST_WRITE")?;
        fs::rename(&tmp, p).map_err(|_| "ERR_PERSIST_RENAME")?;
        Ok(())
    }

    pub fn current_state(&self) -> DurableCbState {
        let mut st = self.inner.lock().unwrap();
        if st.state == DurableCbState::Open {
            if let Some(since) = st.open_since {
                if since.elapsed() >= self.open_timeout {
                    st.state = DurableCbState::HalfOpen;
                    st.audit_log.push("OPEN->HALF_OPEN|MONOTONIC_TIMEOUT".to_string());
                    let _ = self.persist_locked(&st);
                }
            }
        }
        st.state
    }

    pub fn trip_open(&self, reason: &str) -> Result<(), &'static str> {
        let mut st = self.inner.lock().unwrap();
        // Never downgrade TRIPPED_HOLD to OPEN.
        if st.state == DurableCbState::TrippedHold {
            return Ok(());
        }
        st.state = DurableCbState::Open;
        st.open_since = Some(Instant::now());
        st.audit_log.push(format!("TRIP_OPEN|{}", reason));
        self.persist_locked(&st)
    }

    pub fn trip_hold(&self, reason: &str) -> Result<(), &'static str> {
        let mut st = self.inner.lock().unwrap();
        st.state = DurableCbState::TrippedHold;
        st.open_since = None;
        st.audit_log.push(format!("TRIP_HOLD|{}", reason));
        self.persist_locked(&st)
    }

    pub fn record_probe_result(&self, ok: bool) -> Result<DurableCbState, &'static str> {
        let mut st = self.inner.lock().unwrap();
        match st.state {
            DurableCbState::HalfOpen => {
                if ok {
                    st.state = DurableCbState::Closed;
                    st.open_since = None;
                    st.audit_log.push("HALF_OPEN->CLOSED|PROBE_OK".to_string());
                } else {
                    st.state = DurableCbState::Open;
                    st.open_since = Some(Instant::now());
                    st.audit_log.push("HALF_OPEN->OPEN|PROBE_FAIL".to_string());
                }
                self.persist_locked(&st)?;
                Ok(st.state)
            }
            other => Ok(other),
        }
    }

    pub fn authorized_human_reset(
        &self,
        receipt: &HumanResetReceipt,
        now_epoch_s: u64,
    ) -> Result<(), &'static str> {
        let mut st = self.inner.lock().unwrap();
        if !self.allowed_actors.contains(&receipt.actor_id) {
            st.audit_log.push(format!("RESET_DENY|UNAUTH_ACTOR|{}", receipt.actor_id));
            return Err("REJECT_UNAUTHORIZED_ACTOR");
        }
        if receipt.scope != self.expected_scope {
            st.audit_log.push("RESET_DENY|SCOPE_MISMATCH".to_string());
            return Err("REJECT_SCOPE_MISMATCH");
        }
        if now_epoch_s < receipt.issued_epoch_s || now_epoch_s > receipt.expires_epoch_s {
            st.audit_log.push("RESET_DENY|EXPIRED_OR_FUTURE".to_string());
            return Err("REJECT_RECEIPT_EXPIRED");
        }
        if receipt.nonce.is_empty() || st.used_nonces.contains(&receipt.nonce) {
            st.audit_log.push("RESET_DENY|REPLAYED_NONCE".to_string());
            return Err("REJECT_RECEIPT_REPLAY");
        }
        if !receipt.verify_mac(&self.operator_secret) {
            st.audit_log.push("RESET_DENY|BAD_MAC".to_string());
            return Err("REJECT_RECEIPT_BAD_MAC");
        }
        st.used_nonces.insert(receipt.nonce.clone());
        st.state = DurableCbState::Closed;
        st.open_since = None;
        st.audit_log.push(format!("RESET_OK|{}|{}", receipt.actor_id, receipt.nonce));
        self.persist_locked(&st)
    }

    pub fn audit_log(&self) -> Vec<String> {
        self.inner.lock().unwrap().audit_log.clone()
    }
}
